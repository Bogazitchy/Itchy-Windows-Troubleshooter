using ItchyWindowsTroubleshooter.Models;
using ItchyWindowsTroubleshooter.Services;
using Xunit;

namespace ItchyWindowsTroubleshooter.Tests;

public sealed class VerifiedRepairTests
{
    [Theory]
    [InlineData("sfc", "Windows Kaynak Koruması herhangi bir bütünlük ihlali bulamadı.", RepairOutcome.Succeeded)]
    [InlineData("sfc", "Windows Resource Protection found integrity violations.", RepairOutcome.Failed)]
    [InlineData("sfc", "Verification 100% complete.", RepairOutcome.Unverified)]
    [InlineData("dism-restore", "No component store corruption detected.", RepairOutcome.Succeeded)]
    [InlineData("dism-restore", "The component store is repairable.", RepairOutcome.Failed)]
    [InlineData("dism-restore", "The operation completed successfully.", RepairOutcome.Unverified)]
    public async Task RequiresIndependentCleanResult(string id, string evidence, RepairOutcome expected)
    {
        var runner = new Runner(new("", 0, "primary", true), new("", 0, evidence, true));
        var result = await new RepairService(runner).RunAsync(id, CancellationToken.None);
        Assert.Equal(expected, result.Outcome);
        Assert.Equal(expected == RepairOutcome.Succeeded, result.Success);
        Assert.Contains(id == "sfc" ? "/verifyonly" : "/ScanHealth", runner.Commands.Last());
        Assert.Contains("primary", result.Output);
        Assert.Contains(evidence, result.Output);
    }

    [Theory]
    [InlineData(3010, RepairOutcome.RestartRequired)]
    [InlineData(5, RepairOutcome.Failed)]
    public async Task DoesNotMaskPrimaryExit(int code, RepairOutcome expected)
    {
        var runner = new Runner(new CommandResult("", code, "", false));
        var result = await new RepairService(runner).RunAsync("dism-restore", CancellationToken.None);
        Assert.Equal(expected, result.Outcome);
        Assert.Single(runner.Commands);
    }

    [Fact]
    public async Task UpdateRequiresSpecificEvidence()
    {
        var runner = new Runner(new CommandResult("", 0,
            """{"ItchyRepair":true,"Status":"Succeeded","Steps":[{"Name":"Stop bits","Success":true}]}""", true));
        Assert.False((await new RepairService(runner).RunAsync("wu-reset", CancellationToken.None)).Success);
    }

    private sealed class Runner(params CommandResult[] results) : ICommandRunner
    {
        public List<string> Commands { get; } = [];
        public Task<CommandResult> RunCmdAsync(string command, CancellationToken cancellationToken,
            CommandCancellationPolicy policy = CommandCancellationPolicy.StopProcessTree)
        {
            Commands.Add(command);
            return Task.FromResult(results[Commands.Count - 1]);
        }

        public Task<CommandResult> RunPowerShellAsync(string script, CancellationToken cancellationToken,
            bool streamOutput = true, string? displayCommand = null, TimeSpan? timeout = null,
            CommandCancellationPolicy policy = CommandCancellationPolicy.StopProcessTree)
            => RunCmdAsync(script, cancellationToken, policy);

        public Task<CommandResult> RunExecutableAsync(string fileName, string arguments, string displayCommand,
            CancellationToken cancellationToken, TimeSpan timeout, bool streamOutput = false,
            CommandCancellationPolicy policy = CommandCancellationPolicy.StopProcessTree)
            => throw new NotSupportedException();
    }
}
