param([Parameter(Mandatory=$true)][ValidateSet('BuildInstall','Install','Resolve','Validate')][string]$Action,
      [Parameter(Mandatory=$true)][string]$Root,
      [string]$Source,
      [string]$Builder)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
. (Join-Path $PSScriptRoot 'windows-bundle.ps1')
if ($Action -eq 'BuildInstall') { BuildInstall-ClExecSandboxBundle $Builder $Root }
elseif ($Action -eq 'Install') { Install-ClExecSandboxBundle $Source $Root }
elseif ($Action -eq 'Validate') { Get-ClExecSandboxExplicitSelection $Source }
else { Get-ClExecSandboxSelection $Root }
