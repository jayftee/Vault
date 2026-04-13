// <copyright file="CommandParserTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;

using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class CommandParserTests
{
    private static readonly IReadOnlyList<string> EmptyArgs = [];

    private static readonly IReadOnlyList<string> ValidCreateArgs =
    [
        "--VaultName", "my-vault",
        "--VaultUsage", "Test usage",
        "--OwnerSID", "S-1-5-32-544",
        "--ContributorSID", "S-1-5-32-545",
    ];

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void TryParse_WithNullOrWhitespaceAction_ReturnsFalse(string? action)
    {
        var parser = CreateParser();

        var result = parser.TryParse(action!, EmptyArgs, out var dto, out var error);

        Assert.False(result);
        Assert.Null(dto);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_WithNullArguments_ReturnsFalse()
    {
        var parser = CreateParser();

        var result = parser.TryParse("list", null!, out var dto, out var error);

        Assert.False(result);
        Assert.Null(dto);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_WithUnknownAction_ReturnsFalse()
    {
        var parser = CreateParser();

        var result = parser.TryParse("unknown-action", EmptyArgs, out var dto, out var error);

        Assert.False(result);
        Assert.Null(dto);
        Assert.Contains("unknown-action", error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("list")]
    [InlineData("validity")]
    public void TryParse_WithPassthroughAction_ReturnsTrueAndDtoWithCorrectAction(string action)
    {
        var parser = CreateParser();

        var result = parser.TryParse(action, EmptyArgs, out var dto, out var error);

        Assert.True(result);
        Assert.NotNull(dto);
        Assert.Null(error);
        Assert.Equal(action, dto.Action);
    }

    [Fact]
    public void TryParse_WithListAction_ReturnsListVaultsDto()
    {
        var parser = CreateParser();

        var result = parser.TryParse("list", EmptyArgs, out var dto, out _);

        Assert.True(result);
        Assert.IsType<ListVaultsDto>(dto);
    }

    [Fact]
    public void TryParse_WithValidityAction_ReturnsValidityDto()
    {
        var parser = CreateParser();

        var result = parser.TryParse("validity", EmptyArgs, out var dto, out _);

        Assert.True(result);
        Assert.IsType<ValidityDto>(dto);
    }

    [Fact]
    public void TryParse_Create_WithValidArguments_ReturnsCreateVaultDto()
    {
        var parser = CreateParser();

        var result = parser.TryParse("create", ValidCreateArgs, out var dto, out var error);

        Assert.True(result);
        Assert.IsType<CreateVaultDto>(dto);
        Assert.Null(error);

        var createDto = (CreateVaultDto)dto;
        Assert.Equal("my-vault", createDto.VaultName);
        Assert.Equal("Test usage", createDto.VaultUsage);
        Assert.Null(createDto.ExportPath);
    }

    [Fact]
    public void TryParse_Create_WithExportPath_ReturnsCreateVaultDtoWithExportPath()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "my-vault",
            "--VaultUsage", "Test usage",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
            "--ExportPath", @"C:\temp\my-vault.pfx",
        ];

        var result = parser.TryParse("create", args, out var dto, out var error);

        Assert.True(result);
        Assert.IsType<CreateVaultDto>(dto);
        Assert.Null(error);

        var createDto = (CreateVaultDto)dto;
        Assert.Equal(@"C:\temp\my-vault.pfx", createDto.ExportPath);
    }

    [Fact]
    public void TryParse_Create_WithUnsupportedOption_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "my-vault",
            "--VaultUsage", "Test usage",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
            "--ExportPassword", "not-allowed",
        ];

        var result = parser.TryParse("create", args, out var dto, out var error);

        Assert.False(result);
        Assert.Null(dto);
        Assert.Contains("ExportPassword", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_Create_NormalizesSidsToUpperCase()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "my-vault",
            "--VaultUsage", "usage",
            "--OwnerSID", "s-1-5-32-544",
            "--ContributorSID", "s-1-5-32-545",
        ];

        var result = parser.TryParse("create", args, out var dto, out _);

        Assert.True(result);
        var createDto = Assert.IsType<CreateVaultDto>(dto);
        Assert.Equal("S-1-5-32-544", createDto.OwnerSid);
        Assert.Equal("S-1-5-32-545", createDto.ContributorSid);
    }

    [Fact]
    public void TryParse_Create_WithOddArgumentCount_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--VaultName", "my-vault", "--VaultUsage"];

        var result = parser.TryParse("create", args, out var dto, out var error);

        Assert.False(result);
        Assert.Null(dto);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Create_WithNonPrefixedKey_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "VaultName", "my-vault", // missing -- prefix
            "--VaultUsage", "usage",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
        ];

        var result = parser.TryParse("create", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Create_WithEmptyValue_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", string.Empty, // blank value
            "--VaultUsage", "usage",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
        ];

        var result = parser.TryParse("create", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("--VaultUsage", "usage", "--OwnerSID", "S-1-5-32-544", "--ContributorSID", "S-1-5-32-545")]
    [InlineData("--VaultName", "my-vault", "--OwnerSID", "S-1-5-32-544", "--ContributorSID", "S-1-5-32-545")]
    [InlineData("--VaultName", "my-vault", "--VaultUsage", "usage", "--ContributorSID", "S-1-5-32-545")]
    [InlineData("--VaultName", "my-vault", "--VaultUsage", "usage", "--OwnerSID", "S-1-5-32-544")]
    public void TryParse_Create_WithMissingRequiredArgument_ReturnsFalse(params string[] rawArgs)
    {
        var parser = CreateParser();

        var result = parser.TryParse("create", rawArgs, out var dto, out var error);

        Assert.False(result);
        Assert.Null(dto);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Create_WithInvalidOwnerSid_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "my-vault",
            "--VaultUsage", "usage",
            "--OwnerSID", "INVALID-SID",
            "--ContributorSID", "S-1-5-32-545",
        ];

        var result = parser.TryParse("create", args, out _, out var error);

        Assert.False(result);
        Assert.Contains("OwnerSID", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_Create_WithInvalidContributorSid_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "my-vault",
            "--VaultUsage", "usage",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "INVALID-SID",
        ];

        var result = parser.TryParse("create", args, out _, out var error);

        Assert.False(result);
        Assert.Contains("ContributorSID", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_Update_WithVaultUsageOnly_ReturnsUpdateVaultDto()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--VaultName", "my-vault", "--VaultUsage", "New description"];

        var result = parser.TryParse("update", args, out var dto, out var error);

        Assert.True(result);
        Assert.IsType<UpdateVaultDto>(dto);
        Assert.Null(error);

        var updateDto = (UpdateVaultDto)dto;
        Assert.Equal("my-vault", updateDto.VaultName);
        Assert.Equal("New description", updateDto.VaultUsage);
        Assert.Null(updateDto.ContributorSid);
    }

    [Fact]
    public void TryParse_Update_WithContributorSidOnly_ReturnsUpdateVaultDto()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--VaultName", "my-vault", "--ContributorSID", "S-1-5-32-545"];

        var result = parser.TryParse("update", args, out var dto, out _);

        Assert.True(result);
        var updateDto = Assert.IsType<UpdateVaultDto>(dto);
        Assert.Equal("my-vault", updateDto.VaultName);
        Assert.Null(updateDto.VaultUsage);
        Assert.Equal("S-1-5-32-545", updateDto.ContributorSid);
    }

    [Fact]
    public void TryParse_Update_WithBothFields_ReturnsUpdateVaultDto()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "my-vault",
            "--VaultUsage", "New description",
            "--ContributorSID", "S-1-5-32-545",
        ];

        var result = parser.TryParse("update", args, out var dto, out _);

        Assert.True(result);
        var updateDto = Assert.IsType<UpdateVaultDto>(dto);
        Assert.Equal("New description", updateDto.VaultUsage);
        Assert.Equal("S-1-5-32-545", updateDto.ContributorSid);
    }

    [Fact]
    public void TryParse_Update_NormalizesContributorSidToUpperCase()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--VaultName", "my-vault", "--ContributorSID", "s-1-5-32-545"];

        var result = parser.TryParse("update", args, out var dto, out _);

        Assert.True(result);
        var updateDto = Assert.IsType<UpdateVaultDto>(dto);
        Assert.Equal("S-1-5-32-545", updateDto.ContributorSid);
    }

    [Fact]
    public void TryParse_Update_WithMissingVaultName_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--VaultUsage", "New description"];

        var result = parser.TryParse("update", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Update_WithNoUpdateFields_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--VaultName", "my-vault"];

        var result = parser.TryParse("update", args, out _, out var error);

        Assert.False(result);
        Assert.Contains("VaultUsage", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_Update_WithInvalidContributorSid_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--VaultName", "my-vault", "--ContributorSID", "INVALID-SID"];

        var result = parser.TryParse("update", args, out _, out var error);

        Assert.False(result);
        Assert.Contains("ContributorSID", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_List_WithExtraArguments_ReturnsFalseWithError()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--extra", "value"];

        var result = parser.TryParse("list", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Validity_WithExtraArguments_ReturnsFalseWithError()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["--extra", "value"];

        var result = parser.TryParse("validity", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Purge_WithVaultName_ReturnsPurgeVaultDto()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["my-vault"];

        var result = parser.TryParse("purge", args, out var dto, out var error);

        Assert.True(result);
        Assert.IsType<PurgeVaultDto>(dto);
        Assert.Null(error);
        var purgeDto = (PurgeVaultDto)dto;
        Assert.Equal("my-vault", purgeDto.VaultName);
    }

    [Fact]
    public void TryParse_Purge_TrimsWhitespaceFromVaultName()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = [" my-vault "];

        var result = parser.TryParse("purge", args, out var dto, out _);

        Assert.True(result);
        Assert.Equal("my-vault", ((PurgeVaultDto)dto!).VaultName);
    }

    [Fact]
    public void TryParse_Purge_WithNoArgs_ReturnsFalse()
    {
        var parser = CreateParser();

        var result = parser.TryParse("purge", EmptyArgs, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
        Assert.Contains("purge", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_Purge_WithMultipleArgs_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["vault-a", "vault-b"];

        var result = parser.TryParse("purge", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Delete_WithVaultName_ReturnsDeleteVaultDto()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["my-vault"];

        var result = parser.TryParse("delete", args, out var dto, out var error);

        Assert.True(result);
        Assert.IsType<DeleteVaultDto>(dto);
        Assert.Null(error);
        var deleteDto = (DeleteVaultDto)dto;
        Assert.Equal("my-vault", deleteDto.VaultName);
    }

    [Fact]
    public void TryParse_Delete_TrimsWhitespaceFromVaultName()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = [" my-vault "];

        var result = parser.TryParse("delete", args, out var dto, out _);

        Assert.True(result);
        Assert.Equal("my-vault", ((DeleteVaultDto)dto!).VaultName);
    }

    [Fact]
    public void TryParse_Create_WithDuplicateFlag_ReturnsFalseWithError()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "my-vault",
            "--VaultUsage", "first",
            "--VaultName", "duplicate", // duplicate flag
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
        ];

        var result = parser.TryParse("create", args, out _, out var error);

        Assert.False(result);
        Assert.Contains("Duplicate", error, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("VaultName", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_Create_TrimsWhitespaceFromNamedArgValues()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", " my-vault ",
            "--VaultUsage", " usage ",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
        ];

        var result = parser.TryParse("create", args, out var dto, out _);

        Assert.True(result);
        var createDto = Assert.IsType<CreateVaultDto>(dto);
        Assert.Equal("my-vault", createDto.VaultName);
        Assert.Equal("usage", createDto.VaultUsage);
    }

    [Fact]
    public void TryParse_Delete_WithNoArgs_ReturnsFalse()
    {
        var parser = CreateParser();

        var result = parser.TryParse("delete", EmptyArgs, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
        Assert.Contains("delete", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryParse_Delete_WithMultipleArgs_ReturnsFalse()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args = ["vault-a", "vault-b"];

        var result = parser.TryParse("delete", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Testbench_WithAllRequiredArgs_ReturnsTestbenchVaultDto()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "bench-vault",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
            "--ReaderSID", "S-1-5-32-546",
        ];

        var result = parser.TryParse("testbench", args, out var dto, out var error);

        Assert.True(result);
        Assert.IsType<TestbenchVaultDto>(dto);
        Assert.Null(error);
        var tbDto = (TestbenchVaultDto)dto;
        Assert.Equal("bench-vault", tbDto.VaultName);
    }

    [Fact]
    public void TryParse_Testbench_NormalisesSids()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "bench-vault",
            "--OwnerSID", "s-1-5-32-544",
            "--ContributorSID", "s-1-5-32-545",
            "--ReaderSID", "s-1-5-32-546",
        ];

        parser.TryParse("testbench", args, out var dto, out _);

        var tbDto = (TestbenchVaultDto)dto!;
        Assert.StartsWith("S-", tbDto.OwnerSid, StringComparison.Ordinal);
        Assert.StartsWith("S-", tbDto.ContributorSid, StringComparison.Ordinal);
        Assert.StartsWith("S-", tbDto.ReaderSid, StringComparison.Ordinal);
    }

    [Fact]
    public void TryParse_Testbench_WithNoArgs_ReturnsFalse()
    {
        var parser = CreateParser();

        var result = parser.TryParse("testbench", EmptyArgs, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("VaultName")]
    [InlineData("OwnerSID")]
    [InlineData("ContributorSID")]
    [InlineData("ReaderSID")]
    public void TryParse_Testbench_MissingRequiredArg_ReturnsFalse(string missingKey)
    {
        var parser = CreateParser();

        var allArgs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["VaultName"] = "bench-vault",
            ["OwnerSID"] = "S-1-5-32-544",
            ["ContributorSID"] = "S-1-5-32-545",
            ["ReaderSID"] = "S-1-5-32-546",
        };
        allArgs.Remove(missingKey);

        var args = allArgs.SelectMany(kv => new[] { $"--{kv.Key}", kv.Value }).ToList();

        var result = parser.TryParse("testbench", args, out _, out var error);

        Assert.False(result);
        Assert.NotNull(error);
    }

    [Fact]
    public void TryParse_Testbench_ReturnsTestbenchAction()
    {
        var parser = CreateParser();
        IReadOnlyList<string> args =
        [
            "--VaultName", "bench-vault",
            "--OwnerSID", "S-1-5-32-544",
            "--ContributorSID", "S-1-5-32-545",
            "--ReaderSID", "S-1-5-32-546",
        ];

        parser.TryParse("testbench", args, out var dto, out _);

        Assert.Equal("testbench", dto!.Action);
    }

    private static CommandParser CreateParser() =>
    new(new FakeActiveDirectoryService());
}
