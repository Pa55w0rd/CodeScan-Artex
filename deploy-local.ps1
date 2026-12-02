[CmdletBinding()]
param([int]$Port = 0)

$ErrorActionPreference = 'Stop'
$taskRoot = [IO.Path]::GetFullPath($PSScriptRoot)
$projectName = 'codescan-artex-local'
$taskPublishedPorts = [Collections.Generic.HashSet[int]]::new()

function Workspace-Path([string]$Relative) {
    $resolved = [IO.Path]::GetFullPath((Join-Path $taskRoot $Relative))
    if (-not $resolved.StartsWith($taskRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw '构建路径超出当前项目目录'
    }
    return $resolved
}

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program 执行失败，退出码：$LASTEXITCODE" }
}

function New-LocalSecret {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Port-IsAvailable([int]$Candidate) {
    if ($taskPublishedPorts.Contains($Candidate)) { return $false }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Candidate)
    try { $listener.Start(); return $true } catch { return $false } finally { $listener.Stop() }
}

Push-Location $taskRoot
$savedEnvironment = @{}
foreach ($key in @('NEXT_EXPORT', 'NEXT_PUBLIC_MOCK', 'NEXT_TELEMETRY_DISABLED', 'GOOS', 'GOARCH', 'CGO_ENABLED')) {
    $savedEnvironment[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
}
try {
    foreach ($program in @('docker', 'go', 'npm.cmd')) {
        if (-not (Get-Command $program -ErrorAction SilentlyContinue)) { throw "未找到 $program，请先安装对应运行环境" }
    }
    Invoke-Checked 'docker' @('info', '--format', '{{.OSType}}/{{.Architecture}}')
    $envPath = Workspace-Path '.env.local'
    $settings = @{}
    if (Test-Path -LiteralPath $envPath) {
        foreach ($line in [IO.File]::ReadAllLines($envPath)) {
            if ($line -match '^([A-Z0-9_]+)=(.*)$') { $settings[$matches[1]] = $matches[2].Trim().Trim('"').Trim("'") }
        }
    }
    $ownPorts = (& docker ps --filter "label=com.docker.compose.project=$projectName" --filter 'label=com.docker.compose.service=app' --format '{{.Ports}}') -join ' '
    if ($LASTEXITCODE -ne 0) { throw '无法读取 Docker 容器端口' }
    $allPublished = (& docker ps --format '{{.Ports}}') -join ' '
    if ($LASTEXITCODE -ne 0) { throw '无法检查已发布的 Docker 端口' }
    foreach ($match in [regex]::Matches($allPublished, ':(\d+)(?:-(\d+))?->')) {
        $first = [int]$match.Groups[1].Value
        $last = if ($match.Groups[2].Success) { [int]$match.Groups[2].Value } else { $first }
        for ($number = $first; $number -le $last; $number++) { [void]$taskPublishedPorts.Add($number) }
    }
    if ($Port -eq 0) {
        $Port = if ($settings.ContainsKey('CODESCAN_LOCAL_PORT')) { [int]$settings['CODESCAN_LOCAL_PORT'] } else { 17878 }
        while ($Port -le 17978 -and -not ($ownPorts -match "127\.0\.0\.1:${Port}->7878/tcp") -and -not (Port-IsAvailable $Port)) { $Port++ }
    }
    if ($Port -lt 1024 -or $Port -gt 65535 -or (-not ($ownPorts -match "127\.0\.0\.1:${Port}->7878/tcp") -and -not (Port-IsAvailable $Port))) {
        throw "端口 $Port 不可用，请通过 -Port 指定未占用端口"
    }
    $settings['CODESCAN_LOCAL_PORT'] = [string]$Port
    foreach ($entry in @{
        CODESCAN_PG_USER = 'codescan'
        CODESCAN_PG_DB = 'codescan'
        CODESCAN_PG_PASSWORD = (New-LocalSecret)
        CODESCAN_AUDIT_EXECUTION_KEY = (New-LocalSecret)
        CODESCAN_RUNTIME_IMAGE = 'ghcr.io/chu0119/artex:v0.3.80'
    }.GetEnumerator()) {
        if (-not $settings.ContainsKey($entry.Key) -or [string]::IsNullOrWhiteSpace($settings[$entry.Key])) { $settings[$entry.Key] = $entry.Value }
    }
    $envLines = @('# 本机私有部署配置；不要提交或公开。') + @($settings.Keys | Sort-Object | ForEach-Object { "$_=$($settings[$_])" })
    [IO.File]::WriteAllText($envPath, ($envLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
    Write-Host "部署项目：$projectName；本地访问端口：$Port"

    $env:NEXT_EXPORT = '1'
    $env:NEXT_PUBLIC_MOCK = '0'
    $env:NEXT_TELEMETRY_DISABLED = '1'
    Push-Location (Workspace-Path 'web')
    try {
        Invoke-Checked 'npm.cmd' @('ci', '--ignore-scripts', '--no-audit', '--no-fund')
        Invoke-Checked 'npm.cmd' @('run', 'build')
    } finally { Pop-Location }

    $exportRoot = Workspace-Path 'web/out'
    if (-not (Test-Path -LiteralPath (Join-Path $exportRoot 'index.html'))) { throw '前端静态导出缺少 index.html' }
    $stage = Workspace-Path ('data/local-compose-build/stage-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item -Path (Join-Path $exportRoot '*') -Destination $stage -Recurse -Force
    $embedRoot = Workspace-Path 'server/webui/dist'
    if (Test-Path -LiteralPath $embedRoot) {
        $backup = Workspace-Path ('data/local-compose-build/webui-backup-' + [guid]::NewGuid().ToString('N'))
        Move-Item -LiteralPath $embedRoot -Destination $backup
    }
    New-Item -ItemType Directory -Force -Path (Split-Path $embedRoot -Parent) | Out-Null
    Move-Item -LiteralPath $stage -Destination $embedRoot

    $output = Workspace-Path 'dist/local'
    New-Item -ItemType Directory -Force -Path $output | Out-Null
    $commit = (& git rev-parse --short HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw '无法取得源码基线' }
    $version = "codescan-local-$commit-" + (Get-Date -Format 'yyyyMMddHHmmss')
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    Invoke-Checked 'go' @('build', '-trimpath', '-tags', 'embedui', '-ldflags', "-s -w -X main.version=$version", '-o', (Join-Path $output 'artex'), './cmd/artex')
    Invoke-Checked 'go' @('build', '-trimpath', '-ldflags', '-s -w', '-o', (Join-Path $output 'artex-audit'), './cmd/artex-audit')
    $manifest = [ordered]@{
        version = $version
        base_commit = $commit
        worktree_modified = [bool]((& git status --porcelain) -join '')
        built_at = [DateTimeOffset]::Now.ToString('o')
        platform = 'linux/amd64'
        artex_sha256 = (Get-FileHash -LiteralPath (Join-Path $output 'artex') -Algorithm SHA256).Hash.ToLowerInvariant()
        audit_runner_sha256 = (Get-FileHash -LiteralPath (Join-Path $output 'artex-audit') -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [IO.File]::WriteAllText((Join-Path $output 'build-manifest.json'), ($manifest | ConvertTo-Json) + "`n", [Text.UTF8Encoding]::new($false))
    $compose = @('compose', '--project-name', $projectName, '--env-file', $envPath, '-f', (Workspace-Path 'compose.local.yml'))
    Invoke-Checked 'docker' ($compose + @('config', '--quiet'))
    Invoke-Checked 'docker' ($compose + @('up', '-d', '--build', '--wait', '--wait-timeout', '180'))
    $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/health" -TimeoutSec 10
    if (-not $health.ok -or $health.version -ne $version) { throw '运行实例版本与本次构建不一致' }
    Invoke-Checked 'docker' ($compose + @('ps'))
    Write-Host "本地部署完成：http://127.0.0.1:$Port"
    Write-Host "版本：$version；首次访问请设置管理员并在界面配置 LLM。"
} finally {
    foreach ($key in $savedEnvironment.Keys) { [Environment]::SetEnvironmentVariable($key, $savedEnvironment[$key], 'Process') }
    Pop-Location
}
