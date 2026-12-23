package access

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/99designs/gqlgen/graphql"
	"github.com/ho-nl/deployyy-go/nodeid"
	"github.com/ho-nl/deployyy-go/principal"
	"github.com/ho-nl/deployyy-go/subgraph"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

// RecordAccess represents the caller's verified access to one domain record.
type RecordAccess interface {
	TeamRole() string
	OrgID() string
}

// RecordModel is implemented by GraphQL models that resolve their own access scope for child @access fields.
type RecordModel interface {
	ScopeFor(ctx context.Context, p *principal.Principal, ability bool) (RecordAccess, error)
}

// ActionAbility matches the Deployyy GraphQL Ability shape.
type ActionAbility struct {
	Allowed bool    `json:"allowed"`
	Reason  *string `json:"reason,omitempty"`
	Message *string `json:"message,omitempty"`
	Warning *string `json:"warning,omitempty"`
}

// Allow returns an allowed ActionAbility with an optional warning.
func Allow(warning string) *ActionAbility {
	a := &ActionAbility{Allowed: true}
	if warning != "" {
		a.Warning = &warning
	}
	return a
}

// RefuseAbility converts an error into a non-allowed ActionAbility.
func RefuseAbility(err error) (*ActionAbility, error) {
	if err == nil {
		return Allow(""), nil
	}
	var gqlErr *gqlerror.Error
	if errors.As(err, &gqlErr) {
		msg := gqlErr.Message
		a := &ActionAbility{Allowed: false, Message: &msg}
		if reason, ok := gqlErr.Extensions["reason"].(string); ok && reason != "" {
			a.Reason = &reason
		} else if code, ok := gqlErr.Extensions["code"].(string); ok && code != "" {
			a.Reason = &code
		}
		return a, nil
	}
	return nil, err
}

// Kind registers how @access resolves a global ID of a given GraphQL type.
type Kind struct {
	Read    func(ctx context.Context, p *principal.Principal, id string, teams map[string]bool) (RecordAccess, error)
	Refused func(err error) (any, error)
}

// KindOf creates a typed Kind registration for a RecordAccess implementation.
func KindOf[Scope RecordAccess, Ability any](
	read func(context.Context, *principal.Principal, string, map[string]bool) (Scope, error),
	refused func(error) (Ability, error),
) Kind {
	return Kind{
		Read: func(ctx context.Context, p *principal.Principal, id string, teams map[string]bool) (RecordAccess, error) {
			return read(ctx, p, id, teams)
		},
		Refused: func(err error) (any, error) { return refused(err) },
	}
}

var recordIDField = regexp.MustCompile(`([A-Za-z])([a-z0-9]*)Id$`)

type accessKey struct{}

type checkedAccess struct {
	principal *principal.Principal
	scope     RecordAccess
}

// CheckedScope retrieves the verified Principal and RecordAccess populated by @access.
func CheckedScope[Scope RecordAccess](ctx context.Context) (*principal.Principal, Scope, error) {
	var zero Scope
	checked, ok := ctx.Value(accessKey{}).(*checkedAccess)
	if !ok {
		return nil, zero, subgraph.Denial("Access is required.", "FORBIDDEN", "")
	}
	scope, ok := checked.scope.(Scope)
	if !ok {
		return nil, zero, subgraph.Denial("Access is required.", "FORBIDDEN", "")
	}
	return checked.principal, scope, nil
}

// Directive enforces @access(role, kinds) across queries, abilities and mutations.
type Directive struct {
	Namespace      string
	Schema         *ast.Schema
	Kinds          map[string]Kind
	BillingAllowed map[string]bool
	OnRefusal      func(ctx context.Context, p *principal.Principal, field string, teams map[string]bool, err error)
}

// Resolve implements the gqlgen @access directive handler.
func (d *Directive) Resolve(ctx context.Context, obj any, next graphql.Resolver, role string, kinds []string) (any, error) {
	field := graphql.GetFieldContext(ctx)
	_, input := obj.(map[string]any)
	mutation := field.Object == "Mutation"
	if input && !mutation {
		return next(ctx)
	}
	var value any
	id, label := "", ""
	if input {
		var err error
		if value, err = next(ctx); err != nil || value == (*string)(nil) {
			return value, err
		}
		label = *graphql.GetPathContext(ctx).Field
		switch typed := value.(type) {
		case string:
			id = typed
		case *string:
			id = *typed
		}
	}
	model, found := obj.(RecordModel)
	for parent := field.Parent; !input && !found && parent != nil; parent = parent.Parent {
		model, found = parent.Result.(RecordModel)
	}
	if !input && !found && d.Schema != nil {
		arguments := field.Field.ArgumentMap(graphql.GetOperationContext(ctx).Variables)
		for _, argument := range field.Field.Definition.Arguments {
			if text, ok := arguments[argument.Name].(string); ok && id == "" && recordIDField.MatchString(argument.Name) {
				id, label = text, argument.Name
			}
			values, _ := arguments[argument.Name].(map[string]any)
			if argType := d.Schema.Types[argument.Type.Name()]; argType != nil {
				for _, inputField := range argType.Fields {
					if text, ok := values[inputField.Name].(string); ok && inputField.Directives.ForName("access") != nil {
						id, label = text, inputField.Name
					}
				}
			}
		}
	}

	abilityName, typed := strings.CutSuffix(field.Field.Definition.Type.Name(), "ActionAbility")
	abilityKind, knownAbility := d.Kinds[abilityName]
	ability := typed && knownAbility
	if !ability && field.Field.Definition.Type.Name() == "Ability" {
		ability = true
		abilityKind = Kind{Refused: func(err error) (any, error) { return RefuseAbility(err) }}
	}

	teams := map[string]bool{}
	var scope RecordAccess
	p, ok := principal.FromContext(ctx)
	var err error
	if !ok {
		err = subgraph.Denial("Authentication is required.", "UNAUTHENTICATED", "")
	} else {
		kindName, _, parsed := nodeid.Parse(id, d.Namespace)
		kind, known := d.Kinds[kindName]
		expected := recordIDField.FindStringSubmatch(label)
		named, owned := strings.ToLower(label), strings.ToLower(kindName)+"id"
		accepted := parsed && (strings.HasSuffix(named, owned) || strings.HasSuffix(owned, named))
		if kinds != nil {
			accepted = parsed && slices.Contains(kinds, kindName)
		}
		switch {
		case found:
			scope, err = model.ScopeFor(ctx, p, ability)
		case expected == nil:
			err = fmt.Errorf("@access on %s.%s needs an input field that ends in Id", field.Object, field.Field.Name)
		case !known || !accepted:
			err = subgraph.InvalidID(strings.ToUpper(expected[1]) + expected[2])
		default:
			scope, err = kind.Read(ctx, p, id, teams)
		}
		required := strings.ToLower(role)
		if billing := err == nil && strings.EqualFold(scope.TeamRole(), "billing"); billing && !d.BillingAllowed[field.Object+"."+field.Field.Name] {
			err = subgraph.Denial("Team access is required.", "FORBIDDEN", "")
		} else if err == nil && !billing && (!principal.RoleAllows(scope.TeamRole(), required) || required == "billing") {
			err = subgraph.Denial(strings.ToUpper(required[:1])+required[1:]+" access is required.", "FORBIDDEN", "")
		}
		if err != nil && mutation && d.OnRefusal != nil {
			d.OnRefusal(ctx, p, field.Field.Name, teams, err)
		}
	}

	switch {
	case err != nil && ability:
		return abilityKind.Refused(err)
	case err != nil:
		return nil, err
	case input:
		return value, nil
	}
	return next(context.WithValue(ctx, accessKey{}, &checkedAccess{principal: p, scope: scope}))
}
