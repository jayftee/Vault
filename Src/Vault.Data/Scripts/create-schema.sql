-- SQL Server schema for Vault service (from docs/specs/data-models.md.md)
SET XACT_ABORT ON;

BEGIN TRY
    PRINT 'Dropping existing tables (if any) in dependency-safe order...';
    DROP TABLE IF EXISTS dbo.VaultAuditLog;
    DROP TABLE IF EXISTS dbo.VaultSecret;
    DROP TABLE IF EXISTS dbo.VaultKey;
    DROP TABLE IF EXISTS dbo.Vault;

    PRINT 'Creating tables...';

    CREATE TABLE dbo.Vault (
      VaultId UNIQUEIDENTIFIER PRIMARY KEY DEFAULT NEWID(),
      VaultName NVARCHAR(24) NOT NULL UNIQUE,
      VaultUsage NVARCHAR(256) NOT NULL,
      OwnerSid NVARCHAR(256) NOT NULL,
      ContributorSid NVARCHAR(256) NOT NULL,
      IsDeleted BIT NOT NULL DEFAULT 0,
      CreatedBy NVARCHAR(256) NOT NULL,
      CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
      ModifiedBy NVARCHAR(256) NOT NULL,
      ModifiedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );

    CREATE TABLE dbo.VaultKey (
      VaultKeyId UNIQUEIDENTIFIER PRIMARY KEY DEFAULT NEWID(),
      VaultId UNIQUEIDENTIFIER NOT NULL REFERENCES dbo.Vault(VaultId),
      Thumbprint NVARCHAR(256) NOT NULL,
      BindingId UNIQUEIDENTIFIER NOT NULL,
      KeyVersion INT NOT NULL,
      IsActive BIT NOT NULL DEFAULT 0,
      CreatedBy NVARCHAR(256) NOT NULL,
      CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
      ModifiedBy NVARCHAR(256) NOT NULL,
      ModifiedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
      CONSTRAINT IX_VaultKey_Thumbprint_IsActive UNIQUE (Thumbprint, IsActive)
    );

    CREATE TABLE dbo.VaultSecret (
      SecretId UNIQUEIDENTIFIER PRIMARY KEY DEFAULT NEWID(),
      VaultId UNIQUEIDENTIFIER NOT NULL REFERENCES dbo.Vault(VaultId),
      SecretName NVARCHAR(127) NOT NULL,
      SecretUsage NVARCHAR(256) NULL,
      Ciphertext VARBINARY(MAX) NOT NULL,
      Nonce VARBINARY(MAX) NOT NULL,
      EncryptedDek VARBINARY(MAX) NOT NULL,
      ReaderSid NVARCHAR(256) NOT NULL,
      IsDeleted BIT NOT NULL DEFAULT 0,
      Version ROWVERSION NOT NULL,
      CreatedBy NVARCHAR(256) NOT NULL,
      CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
      ModifiedBy NVARCHAR(256) NOT NULL,
      ModifiedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
      CONSTRAINT UQ_VaultSecret_VaultId_SecretName UNIQUE (VaultId, SecretName)
    );

    CREATE TABLE dbo.VaultAuditLog (
      LogId BIGINT IDENTITY(1,1) PRIMARY KEY,
      CorrelationId UNIQUEIDENTIFIER NOT NULL,
      VaultName NVARCHAR(24) NULL,
      SecretName NVARCHAR(127) NULL,
      Operation NVARCHAR(50) NOT NULL,
      IPAddress NVARCHAR(45) NULL,
      Success BIT NOT NULL,
      StatusCode INT NULL,
      Details NVARCHAR(MAX) NULL,
      PerformedBy NVARCHAR(256) NOT NULL,
      PerformedBySid NVARCHAR(256) NOT NULL,
      ApiVersion NVARCHAR(20) NOT NULL,
      PerformedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );

    -- Indexes
    CREATE INDEX IX_VaultAuditLog_VaultName_SecretName ON dbo.VaultAuditLog (VaultName, SecretName);
    CREATE INDEX IX_VaultAuditLog_IPAddress ON dbo.VaultAuditLog (IPAddress);
    CREATE INDEX IX_VaultAuditLog_PerformedBy ON dbo.VaultAuditLog (PerformedBy);

    PRINT 'Schema created successfully.';
END TRY
BEGIN CATCH
    PRINT 'Error while creating schema:';
    PRINT ERROR_MESSAGE();
    THROW;
END CATCH
