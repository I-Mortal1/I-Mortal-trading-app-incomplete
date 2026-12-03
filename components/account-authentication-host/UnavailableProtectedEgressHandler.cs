namespace IMortal.AccountAuthentication;

// Until an attested transport is enrolled, this handler owns no network transport.
internal sealed class UnavailableProtectedEgressHandler : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
            return Task.FromCanceled<HttpResponseMessage>(cancellationToken);

        return Task.FromException<HttpResponseMessage>(
            new HttpRequestException("TEE_PROTECTED_EGRESS_REQUIRED"));
    }
}
