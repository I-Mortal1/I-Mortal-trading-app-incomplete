using IMortal.NativeDeviceSession.Server.Scaling;
using Microsoft.AspNetCore.Antiforgery;

public sealed record ScalingApprovalRequest(string ReviewDigest);
public static class ScalingApprovalEndpoints
{
    public static void MapScalingApprovalEndpoints(this WebApplication app)
    {
        var group=app.MapGroup("/operator/capacity-approvals");
        group.AddEndpointFilter(async (context,next)=>{
            var http=context.HttpContext;
            http.Response.Headers.CacheControl="no-store";
            http.Response.Headers["Referrer-Policy"]="no-referrer";
            // Unaccepted administrative authority must stop before session/store callbacks.
            try{AgentScalingAdministrativeAdmission.RequireAccepted();}
            catch(InvalidOperationException){return Results.StatusCode(503);}
            var session=http.RequestServices.GetService<IAgentScalingOperatorSession>();
            if(session is null||http.RequestServices.GetService<AgentScalingApprovalReviewService>() is null)
                return Results.StatusCode(503);
            try{await session.RequireAuthenticatedOperatorAsync(AgentScalingOperatorApproval.Recipient,http.RequestAborted);}
            catch(OperationCanceledException){throw;}
            catch{return Results.StatusCode(403);}
            return await next(context);
        });
        group.MapGet("/csrf",(HttpContext context,IAntiforgery antiforgery)=>
            Results.Ok(new{token=antiforgery.GetAndStoreTokens(context).RequestToken}));
        group.MapGet("/{fingerprint}",async(string fingerprint,HttpContext context)=>{
            try{return Results.Ok(await context.RequestServices.GetRequiredService<AgentScalingApprovalReviewService>().GetAsync(fingerprint,context.RequestAborted));}
            catch(Exception e)when(e is ArgumentException or InvalidOperationException){return Results.StatusCode(409);}
        });
        group.MapPost("/{fingerprint}/approve",async(string fingerprint,ScalingApprovalRequest request,HttpContext context,IAntiforgery antiforgery)=>{
            try{await antiforgery.ValidateRequestAsync(context);}
            catch(AntiforgeryValidationException){return Results.StatusCode(403);}
            try{
                await context.RequestServices.GetRequiredService<AgentScalingApprovalReviewService>().ApproveAsync(fingerprint,request.ReviewDigest,context.RequestAborted);
                return Results.Ok(new{approved=true,planFingerprint=fingerprint});
            }
            catch(Exception e)when(e is ArgumentException or InvalidOperationException){return Results.StatusCode(409);}
        });
    }
}
