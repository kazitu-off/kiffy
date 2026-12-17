$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!$env:ANDROID_HOME -and (Test-Path C:/Android/Sdk)) { $env:ANDROID_HOME = 'C:/Android/Sdk' }
$dir = Join-Path $env:LOCALAPPDATA 'Kiffy/Signing'
New-Item -ItemType Directory -Force $dir | Out-Null
$store = Join-Path $dir 'release.p12'
$secret = Join-Path $dir 'release.dpapi'
if (!(Test-Path $secret) -and !(Test-Path $store)) {
    $random = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
    ConvertTo-SecureString ([Convert]::ToBase64String($random)) -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $secret
}
$env:KIFFY_SIGNING_STORE = $store
$env:KIFFY_SIGNING_PASSWORD = [Net.NetworkCredential]::new('',(Get-Content $secret | ConvertTo-SecureString)).Password
try {
    if (!(Test-Path $store)) {
        & keytool -genkeypair -keystore $store -storetype PKCS12 -storepass:env KIFFY_SIGNING_PASSWORD -keyalg RSA -keysize 3072 -validity 10000 -alias kiffy -dname 'CN=Kiffy'
        if ($LASTEXITCODE) { throw 'Signing key generation failed' }
    }
    & gradle -p mobile/android :app:assembleRelease
    if ($LASTEXITCODE) { throw 'Android build failed' }
    Copy-Item mobile/android/app/build/outputs/apk/release/app-release.apk kiffy.apk -Force
    Compress-Archive -Path kiffy.apk,README.md,app.html,kiffy_server.py,manifest.json,sw.js,icon*.png,index.html,android.html,LICENSE -DestinationPath kiffy-mobile.zip -Force
} finally {
    Remove-Item Env:KIFFY_SIGNING_PASSWORD,Env:KIFFY_SIGNING_STORE
}
