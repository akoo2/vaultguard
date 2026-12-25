/// <summary>The tests may only run where nothing real can be touched: Windows Sandbox or a GitHub-hosted runner.</summary>
static class ThrowawayMachine
{
    static bool Is(string name, string value) => Environment.GetEnvironmentVariable(name) == value;

    // The account name is checked as well, so setting environment variables on a real PC isn't enough.
    public static bool IsThis =>
        Environment.UserName == "WDAGUtilityAccount" ||
        (Environment.UserName == "runneradmin" && Is("GITHUB_ACTIONS", "true") && Is("RUNNER_ENVIRONMENT", "github-hosted"));
}
