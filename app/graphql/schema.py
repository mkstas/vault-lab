from ariadne import ScalarType, load_schema_from_path, make_executable_schema
from ariadne.asgi import GraphQL

from app.graphql.context import GraphQLSessionMiddleware, get_context_value
from app.graphql.directives import IsAdminDirective, IsAuthenticatedDirective
from app.graphql.resolvers import audit_event_type, mutation, query


datetime_scalar = ScalarType("DateTime")
json_scalar = ScalarType("JSON")


@datetime_scalar.serializer
def _serialize_datetime(value):
    return value.isoformat() if value is not None else None


@json_scalar.serializer
def _serialize_json(value):
    return value


type_defs = load_schema_from_path("app/graphql/schema.graphql")

schema = make_executable_schema(
    type_defs,
    query,
    mutation,
    audit_event_type,
    datetime_scalar,
    json_scalar,
    directives={
        "isAuthenticated": IsAuthenticatedDirective,
        "isAdmin": IsAdminDirective,
    },
    convert_names_case=True,
)

graphql_app = GraphQLSessionMiddleware(
    GraphQL(schema, context_value=get_context_value, debug=True)
)
