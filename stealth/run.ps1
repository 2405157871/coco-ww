#Requires -Version 5.1
<#
    coco-ww 伪装启动器
    -------------------
    运行顺序：定位项目根 → 检查提权 → 构建/复用影子运行时 → 检测面预检
              →（有影子时）从影子宿主启动；源码环境自动降级。

    用法：
      伪装启动.cmd                     双击即可（会自动提权）
      伪装启动.cmd -Yes                预检有暴露项也照常启动
      伪装启动.cmd -SkipCheck          跳过预检，直接启动
      伪装启动.cmd -NoLaunch           只构建 + 预检，不启动
      伪装启动.cmd -Force              重建影子运行时（换了运行环境后用）
      伪装启动.cmd -Restore            删掉影子运行时，回到原版启动方式

    不伪装的原版入口：启动 coco-ww.bat（跑 main.py），随时可用。
#>
[CmdletBinding()]
param(
    [switch]$Yes,
    [switch]$SkipCheck,
    [switch]$NoLaunch,
    [switch]$Force,
    [switch]$Restore
)

$ErrorActionPreference = 'Stop'
$stealthRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$appRoot = Split-Path -Parent $stealthRoot

function Write-Step($text) { Write-Host "== $text ==" -ForegroundColor Cyan }
function Write-Ok($text)   { Write-Host "   [ok]   $text" -ForegroundColor Green }
function Write-Skip($text) { Write-Host "   [--]   $text" -ForegroundColor DarkGray }
function Write-Warn($text) { Write-Host "   [warn] $text" -ForegroundColor Yellow }
function Write-Bad($text)  { Write-Host "   [fail] $text" -ForegroundColor Red }

Write-Host ''
Write-Host '  coco-ww 伪装启动器' -ForegroundColor White
Write-Host '  -------------------------------------------' -ForegroundColor DarkGray

Write-Step '定位项目根目录'
foreach ($marker in @('main.py', 'config.py', 'stealth_main.py')) {
    if (-not (Test-Path (Join-Path $appRoot $marker))) {
        throw "不像 coco-ww 目录（缺少 $marker）：$appRoot"
    }
}
Write-Ok $appRoot

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    Write-Ok '管理员权限（注入输入必需）'
} else {
    Write-Bad '当前不是管理员：输入注入会失败，请用 伪装启动.cmd 启动（会自动提权）'
    exit 2
}

function Resolve-Python {
    $bundled = Join-Path $appRoot 'python'
    $candidates = @(
        (Join-Path $bundled 'python.exe'),
        (Join-Path $appRoot '.venv\Scripts\python.exe'),
        (Join-Path $appRoot '.venv\Scripts\pythonw.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }
    $found = Get-Command python -ErrorAction SilentlyContinue
    if ($found) { return $found.Source }
    return $null
}

$python = Resolve-Python
if (-not $python) {
    Write-Bad '找不到 Python：发布包应有 python\python.exe，源码环境应有 .venv\Scripts\python.exe'
    Write-Host '   原版入口仍然可用：启动 coco-ww.bat' -ForegroundColor Yellow
    exit 4
}
Write-Ok "解释器 $python"

if ($Restore) {
    Write-Step '清理影子运行时'
    Push-Location $appRoot
    try {
        & $python -X utf8 -m stealthfw restore
        $rc = $LASTEXITCODE
    } finally { Pop-Location }
    if ($rc -ne 0) {
        Write-Bad "stealthfw restore 失败（exit=$rc）"
        Write-Host '   可手动删除：根目录的 stealth_launch.cmd / stealth_shadow.txt，' -ForegroundColor Yellow
        Write-Host '   以及 %LOCALAPPDATA% 下 stealth_shadow.txt 第一行指向的宿主目录。' -ForegroundColor Yellow
        exit $rc
    }
    Write-Host '   已删除生成的宿主目录与 stealth_launch.cmd / stealth_shadow.txt。' -ForegroundColor Green
    Write-Host '   原版启动方式：启动 coco-ww.bat' -ForegroundColor Green
    exit 0
}

$runtime = Join-Path $appRoot 'python'
$haveRuntime = (Test-Path (Join-Path $runtime 'Lib')) -and
    [bool](Get-ChildItem $runtime -Filter 'python3*.dll' -ErrorAction SilentlyContinue)

Write-Step '检查影子运行时'
$stateFile = Join-Path $appRoot 'stealth_shadow.txt'
$launchFile = Join-Path $appRoot 'stealth_launch.cmd'

function Read-Shadow {
    if (-not (Test-Path $stateFile)) { return $null }
    $lines = @(Get-Content $stateFile)
    if ($lines.Count -lt 3) { return $null }
    return [pscustomobject]@{ Host = $lines[0]; Loader = $lines[1]; App = $lines[2] }
}

$shadow = $null
$ready = $false
if (-not $haveRuntime) {
    Write-Warn '源码环境：没有 python\ 运行环境，跳过影子运行时（进程名/镜像路径无法伪装）'
    Write-Skip '其余伪装层（身份、窗口标题、日志名、输入、采集）照常生效'
} else {
    $shadow = Read-Shadow
    $ready = $shadow -and (Test-Path $shadow.Host) -and (Test-Path $shadow.Loader) -and
        (Test-Path $shadow.App) -and (Test-Path $launchFile)
    if ($ready -and -not $Force) {
        Write-Ok "宿主 $($shadow.Host)"
    } else {
        Write-Warn ($(if ($Force) { '按 -Force 重建影子运行时' } else { '影子运行时缺失，正在构建' }))
        Push-Location $appRoot
        try {
            & $python -X utf8 -m stealthfw prepare $(if ($Force) { '--force' })
            if ($LASTEXITCODE -ne 0) { Write-Bad "stealthfw prepare 失败（exit=$LASTEXITCODE）" }
        } finally { Pop-Location }
        $shadow = Read-Shadow
        $ready = $shadow -and (Test-Path $shadow.Host) -and (Test-Path $shadow.Loader) -and
            (Test-Path $shadow.App) -and (Test-Path $launchFile)
        if ($ready) { Write-Ok "宿主 $($shadow.Host)" }
        else { Write-Bad '影子运行时构建失败：只能降级启动（进程名/镜像路径暴露）' }
    }
}

if ($SkipCheck) {
    Write-Step '预检已跳过（-SkipCheck）'
} elseif (-not $ready) {
    Write-Step '预检跳过（源码降级模式）'
    Write-Host '   没有影子运行时，镜像路径与工作目录两项必然暴露；其余层在进程内照常安装。' -ForegroundColor DarkGray
} else {
    Write-Step '检测面预检'
    $reportFile = Join-Path $env:TEMP ('~' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
    try {
        Start-Process -FilePath $shadow.Host `
            -ArgumentList @('-m', 'stealthfw', 'selfcheck', '--json', '--out', ('"{0}"' -f $reportFile)) `
            -WorkingDirectory $appRoot -WindowStyle Hidden -Wait -ErrorAction Stop
    } catch {
        Write-Warn "自检进程未能启动：$($_.Exception.Message)"
    }
    if (-not (Test-Path $reportFile)) {
        Write-Warn '预检没有产出报告（可加 -SkipCheck 跳过）'
    } else {
        $report = Get-Content $reportFile -Raw -Encoding UTF8 | ConvertFrom-Json
        Remove-Item $reportFile -Force -ErrorAction SilentlyContinue
        foreach ($check in $report.checks) {
            $line = '{0,-20} {1}' -f $check.name, $check.detail
            if ($check.ok) { Write-Ok $line } else { Write-Bad $line }
        }
        $failures = @($report.failures)
        if ($failures.Count -eq 0) {
            Write-Ok '全部检测面已收敛：没有稳定特征暴露'
        } else {
            Write-Bad "仍有 $($failures.Count) 项暴露（见上）"
            if (-not $Yes) {
                $answer = Read-Host '   仍要继续启动吗？(y/N)'
                if ($answer -ne 'y' -and $answer -ne 'Y') {
                    Write-Host '   已取消。' -ForegroundColor Yellow
                    exit 3
                }
            }
        }
        $ace = ($report.checks | Where-Object { $_.name -eq 'anti_cheat_present' }).detail
        if ($ace) { Write-Host "   ACE 状态：$ace" -ForegroundColor DarkGray }
    }
}

if ($NoLaunch) {
    Write-Step '仅预检模式（-NoLaunch），不启动'
    if ($ready) { Write-Host "   手动启动：$launchFile" }
    else { Write-Host "   手动启动：$python -X utf8 stealth_main.py" }
    exit 0
}

Write-Step '启动 coco-ww'
if ($ready) {
    Start-Process -FilePath $launchFile -WorkingDirectory $appRoot -WindowStyle Hidden
    Start-Sleep -Seconds 4
    $name = [IO.Path]::GetFileNameWithoutExtension($shadow.Host)
    $proc = Get-Process -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc) {
        Write-Ok "进程已启动：$($proc.ProcessName).exe  (PID $($proc.Id))"
        Write-Host "   进程路径：$($proc.Path)" -ForegroundColor DarkGray
        Write-Host "   窗口标题：$(if ($proc.MainWindowTitle) { $proc.MainWindowTitle } else { '（初始化中）' })" -ForegroundColor DarkGray
    } else {
        Write-Warn '启动命令已发出，但还没看到进程；稍等几秒'
    }
} else {
    $pythonw = Join-Path (Split-Path -Parent $python) 'pythonw.exe'
    if (-not (Test-Path $pythonw)) { $pythonw = $python }
    Start-Process -FilePath $pythonw -ArgumentList @('-X', 'utf8', 'stealth_main.py') `
        -WorkingDirectory $appRoot
    Write-Ok '已用本地解释器启动（源码降级模式）'
}

Write-Host ''
Write-Host '  接下来：' -ForegroundColor White
Write-Host '   1. 在 coco-ww 窗口点“开始”——它会自己启动鸣潮'
Write-Host '   2. 输入后端默认已是伪装 PostMessage（syscall 直发 + 抖动），设置里仍可切回 SendInput/Pynput'
Write-Host '   3. 想回原版：直接双击 启动 coco-ww.bat'
Write-Host '   4. 建议先用可抛弃账号跑一遍，确认流程正常再上正号'
Write-Host ''
Write-Host '  注意：内核加载回调 / 内存字符串 / 行为统计这三层，客户端伪装覆盖不到。' -ForegroundColor DarkYellow
Write-Host '        本框架能去掉黑名单式命中，不能保证不封号。' -ForegroundColor DarkYellow
Write-Host ''
exit 0
