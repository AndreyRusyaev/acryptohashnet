Set-StrictMode -version Latest
$ErrorActionPreference = 'Stop'

$Configuration = "Release"

$SrcDir = "$PSScriptRoot/../src"
$OutDir = "$PSScriptRoot/../src/acryptohashnet/bin/$Configuration"
$TargetDir = "$PSScriptRoot/../bin"

dotnet build "$SrcDir/acryptohashnet.slnx" --configuration $Configuration
if ($LASTEXITCODE -ne 0)
{
    throw "dotnet build failed with exit code $LASTEXITCODE."
}

New-Item -Force -Type Directory $TargetDir | Out-Null
Compress-Archive -Force "$OutDir/net*" $TargetDir/acryptohashnet.zip
Copy-Item -Force "$OutDir/*.nupkg" $TargetDir

$ZipPackage = Get-Item "$TargetDir/acryptohashnet.zip"
$NugetPackages = Get-Item "$OutDir/*.nupkg"

Write-Output "Success. Created:"
Write-Output $ZipPackage
Write-Output $NugetPackages
