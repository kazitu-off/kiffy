$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!(Test-Path .venv/Scripts/python.exe)) { python -m venv .venv }
function Invoke-KiffyPython {
    & .venv/Scripts/python.exe @args
    if ($LASTEXITCODE) { throw "Python failed ($LASTEXITCODE)" }
}
Invoke-KiffyPython -m pip install -r requirements-windows.txt
New-Item -ItemType Directory -Force build | Out-Null
$common = @('--noconfirm','--onefile','--icon',"$PSScriptRoot/icon.png",'--specpath','build','--log-level','WARN')
Invoke-KiffyPython -m PyInstaller @common --name KiffyCLI "$PSScriptRoot/kiffy_client.py"
$assets = foreach ($file in 'app.html','index.html','android.html','manifest.json','sw.js','version.json','icon-192.png','icon-512.png','icon.png') {
    '--add-data'
    "$PSScriptRoot/$file;."
}
Invoke-KiffyPython -m PyInstaller @common @assets --windowed --name Kiffy "$PSScriptRoot/desktop.py"
Invoke-KiffyPython -m PyInstaller @common @assets --name KiffyServer "$PSScriptRoot/kiffy_server.py"
$check = Start-Process -FilePath "$PSScriptRoot/dist/Kiffy.exe" -ArgumentList '--self-test' -WindowStyle Hidden -Wait -PassThru
if ($check.ExitCode -ne 0) { throw 'Kiffy WebView2 self-test failed' }
Compress-Archive -Path dist/Kiffy.exe,dist/KiffyCLI.exe,dist/KiffyServer.exe,LICENSE,README.md -DestinationPath dist/Kiffy-Windows.zip -Force
Copy-Item dist/Kiffy-Windows.zip windows.zip -Force
