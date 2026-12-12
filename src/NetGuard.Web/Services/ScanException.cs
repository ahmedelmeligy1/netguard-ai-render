namespace NetGuard.Web.Services;

/// <summary>A scan that cannot start, with a message that is safe to show the user.</summary>
public sealed class ScanException : Exception
{
    public ScanException(string message)
        : base(message)
    {
    }
}
