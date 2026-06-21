# Setup PostgreSQL for Blockchain MFA
param(
    [string]$PostgresPassword = "postgres",
    [string]$DbUser = "mfa",
    [string]$DbPass = "mfa_dev_password",
    [string]$DbName = "blockchain_mfa",
    [string]$TestDbName = "blockchain_mfa_test"
)

Write-Host "Setting up PostgreSQL database..." -ForegroundColor Cyan

# Set password for temporary use
$env:PGPASSWORD = $PostgresPassword

# Check if psql is available
$psql = Get-Command psql -ErrorAction SilentlyContinue
if (-not $psql) {
    Write-Host "psql not found. Please add PostgreSQL bin to PATH." -ForegroundColor Red
    exit 1
}

# Create user if not exists
Write-Host "Creating user $DbUser..." -ForegroundColor Yellow
psql -U postgres -c "DO \$do\$ BEGIN IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '$DbUser') THEN CREATE ROLE $DbUser LOGIN PASSWORD '$DbPass'; END IF; END \$do\$;" 2>$null

# Create databases
Write-Host "Creating database $DbName..." -ForegroundColor Yellow
psql -U postgres -c "CREATE DATABASE $DbName OWNER $DbUser;" 2>$null

Write-Host "Creating test database $TestDbName..." -ForegroundColor Yellow
psql -U postgres -c "CREATE DATABASE $TestDbName OWNER $DbUser;" 2>$null

# Grant permissions
Write-Host "Granting permissions..." -ForegroundColor Yellow
psql -U postgres -c "GRANT ALL PRIVILEGES ON DATABASE $DbName TO $DbUser;"
psql -U postgres -c "GRANT ALL PRIVILEGES ON DATABASE $TestDbName TO $DbUser;"

Remove-Item Env:\PGPASSWORD

Write-Host @"

✅ PostgreSQL setup complete!

Connection strings:
  DATABASE_URL=postgresql://${DbUser}:${DbPass}@localhost:5432/${DbName}?schema=public
  TEST_DATABASE_URL=postgresql://${DbUser}:${DbPass}@localhost:5432/${TestDbName}?schema=public
"@ -ForegroundColor Green
