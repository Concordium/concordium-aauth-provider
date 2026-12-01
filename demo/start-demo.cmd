@echo off
rem Starts the local AAuth demo. Open http://127.0.0.1:4810 in a browser. Close this window (or Ctrl+C) to stop.
cd /d "%~dp0.."
if not exist "demo\whoami\node_modules" (
  echo First run: installing the reference whoami's runtime packages...
  if not exist "demo\whoami\src\index.ts" git clone https://github.com/aauth-dev/whoami.git demo\whoami
  pushd demo\whoami
  git checkout -q 85ec1e718b844ba96f7eb67f9c09573195ce440a
  call npm install --omit=dev --ignore-scripts --no-audit --no-fund
  popd
)
start "" http://127.0.0.1:4810
node --import tsx demo\server.ts
