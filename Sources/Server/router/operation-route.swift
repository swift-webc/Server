import HTTP

public func route<Operation>(
    _ endpoint: HTTPEndpoint,
    operation: Operation,
    errors:
        RouteErrorMapper = .none
) -> Route
where
    Operation:
        ServerOperation
{
    Route.typed(
        endpoint,
        request:
            Operation.Contract.Request.self,
        errors:
            errors
    ) { request, httpRequest, _ in
        let input:
            Operation.Input

        do {
            input =
                try await operation.input(
                    from: request,
                    context: httpRequest
                )
        } catch {
            throw RoutePhasedError(
                error,
                phase: .input
            )
        }

        let output:
            Operation.Output

        do {
            output =
                try await operation.execute(
                    input
                )
        } catch {
            throw RoutePhasedError(
                error,
                phase: .operation
            )
        }

        do {
            return try await operation.response(
                from: output
            )
        } catch {
            throw RoutePhasedError(
                error,
                phase: .output
            )
        }
    }
}
