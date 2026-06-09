param(
  [string]$PostgresPassword = $env:POSTGRES_PASSWORD
)

$ErrorActionPreference = "Stop"

$psqlCandidates = @(
  "C:\Program Files\PostgreSQL\16\bin\psql.exe",
  "C:\Program Files\PostgreSQL\17\bin\psql.exe",
  "C:\Program Files\PostgreSQL\15\bin\psql.exe"
)

$psql = $psqlCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

if (-not $psql) {
  $command = Get-Command psql -ErrorAction SilentlyContinue
  if ($command) {
    $psql = $command.Source
  }
}

if (-not $psql) {
  Write-Error "psql.exe was not found. Install PostgreSQL first: winget install -e --id PostgreSQL.PostgreSQL.16"
}

$sql = @"
DO `$`$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'mfa') THEN
    CREATE USER mfa WITH PASSWORD 'mfa_dev_password';
  ELSE
    ALTER USER mfa WITH PASSWORD 'mfa_dev_password';
  END IF;
END
`$`$;

SELECT 'CREATE DATABASE blockchain_mfa OWNER mfa'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'blockchain_mfa')\gexec

SELECT 'CREATE DATABASE blockchain_mfa_test OWNER mfa'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'blockchain_mfa_test')\gexec

ALTER ROLE mfa CREATEDB;
ALTER DATABASE blockchain_mfa OWNER TO mfa;
ALTER DATABASE blockchain_mfa_test OWNER TO mfa;
"@

$tempSql = Join-Path $env:TEMP "doantn-setup-postgres.sql"
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($tempSql, $sql, $utf8NoBom)

Write-Host "Using psql: $psql"
if ($PostgresPassword) {
  $env:PGPASSWORD = $PostgresPassword
  Write-Host "Using POSTGRES_PASSWORD from environment/parameter for postgres superuser authentication."
} else {
  Write-Host "You may be prompted for the postgres superuser password created during PostgreSQL installation."
}
& $psql -v ON_ERROR_STOP=1 -U postgres -d postgres -f $tempSql
if ($LASTEXITCODE -ne 0) {
  throw "PostgreSQL setup failed. Check the postgres superuser password and try again."
}

Write-Host "PostgreSQL dev and test role/databases are ready."
