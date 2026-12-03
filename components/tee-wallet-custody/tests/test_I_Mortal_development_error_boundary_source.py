"""I_Mortal source-only error boundary; never emit request or exception fixtures."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class DevelopmentErrorBoundarySource(unittest.TestCase):
    def source(self):return (ROOT/'components/account-authentication-host/Program.cs').read_text(encoding='utf-8')
    def test_started_and_cancelled_responses_abort_before_status_handlers(self):
        s=self.source()
        self.assertRegex(s,r'try \{ await next\(\); \}\s*catch \(Exception\) when \(context.Response.HasStarted\) \{ context.Abort\(\); \}\s*catch \(OperationCanceledException\) when \(context.RequestAborted.IsCancellationRequested\) \{ context.Abort\(\); \}\s*catch \(DeviceBoundAccountUnavailableException\)')
        self.assertLess(s.index('catch (DeviceBoundAccountUnavailableException)'),s.index('catch (DeviceEnrollmentUnavailableException)'))
        self.assertIn('catch (Exception) { context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable; }',s)
    def test_default_development_logging_providers_cleared(self):
        s=self.source();self.assertIn('builder.Logging.ClearProviders();',s)
        self.assertLess(s.index('var builder = WebApplication.CreateBuilder(args);'),s.index('builder.Logging.ClearProviders();'))
        self.assertLess(s.index('builder.Logging.ClearProviders();'),s.index('builder.Services.AddHttpClient'))
        self.assertNotIn('builder.Logging.AddConsole',s)
if __name__=='__main__':unittest.main(verbosity=2)
