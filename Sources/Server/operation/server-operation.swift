import HTTP

/// One endpoint's work in three steps: request to input, input to output,
/// output to response. An operation is a value, so it carries what it needs
/// (a logger, a store, a key) from the service's state:
///
///     route(Lead.Submit.endpoint, operation: Lead.Submit.Operation(logger: state.logger))
///
/// `route(_:operation:errors:)` tags a failure with the step it came from
/// (input, operation, output) for the error mappers and the activity log.
public protocol ServerOperation: Sendable {
    associatedtype Contract:
        ServerContract

    associatedtype Input =
        Contract.Request

    associatedtype Output =
        Contract.Response

    func input(
        from request: Contract.Request,
        context: HTTPRequest
    ) async throws -> Input

    func execute(
        _ input: Input
    ) async throws -> Output

    func response(
        from output: Output
    ) async throws -> Contract.Response
}

public extension ServerOperation
where
    Input == Contract.Request
{
    func input(
        from request: Contract.Request,
        context _: HTTPRequest
    ) async throws -> Input {
        request
    }
}

public extension ServerOperation
where
    Output == Contract.Response
{
    func response(
        from output: Output
    ) async throws -> Contract.Response {
        output
    }
}
