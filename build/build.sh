#! /bin/bash
set -o errexit -o nounset -o pipefail

THISSCRIPTDIRECTORY=$(dirname -- "$0");

pwsh -ExecutionPolicy ByPass -NoProfile -file "${THISSCRIPTDIRECTORY}/build.ps1"