#Requires -Version 7.0
param(
    [Parameter(ValueFromRemainingArguments)]
    [string[]] $CargoOptions
)

$ErrorActionPreference = 'Stop'
if (-not $CargoOptions) {
    $CargoOptions = @('--locked', '--release', '--features', 'gui', '--bins')
}

$projectDirectory = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $projectDirectory
try {
    if ([Console]::IsOutputRedirected -or [Console]::IsErrorRedirected -or [Console]::WindowWidth -lt 60) {
        & cargo build @CargoOptions
        exit $LASTEXITCODE
    }

    $startInfo = [System.Diagnostics.ProcessStartInfo]::new(
        (Get-Command cargo -CommandType Application).Source
    )
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.WorkingDirectory = $projectDirectory
    if ($Host.UI.SupportsVirtualTerminal) {
        $startInfo.Environment['CARGO_TERM_COLOR'] = 'always'
    }
    $startInfo.ArgumentList.Add('build')
    foreach ($option in $CargoOptions) {
        $startInfo.ArgumentList.Add($option)
    }

    $frames = @(
        ' /\_/\  ( o.o )  > ^ <  '
        ' /\_/\  ( ^.^ )  > ^ <  '
        ' /\_/\  ( -.- )  > ^ <  '
        ' /\_/\  ( o.o )  > ^ <  '
    )
    $colors = @([ConsoleColor]::Cyan, [ConsoleColor]::Magenta, [ConsoleColor]::Blue, [ConsoleColor]::Green)
    $clearLine = "`r" + (' ' * 59) + "`r"
    $process = [System.Diagnostics.Process]::Start($startInfo)
    $visible = $false
    try {
        $streams = @(
            @{ Reader = $process.StandardOutput; Writer = [Console]::Out; Line = $process.StandardOutput.ReadLineAsync() }
            @{ Reader = $process.StandardError; Writer = [Console]::Error; Line = $process.StandardError.ReadLineAsync() }
        )
        $frame = 0
        while ($null -ne $streams[0].Line -or $null -ne $streams[1].Line) {
            foreach ($stream in $streams) {
                while ($null -ne $stream.Line -and $stream.Line.IsCompleted) {
                    $line = $stream.Line.GetAwaiter().GetResult()
                    if ($null -eq $line) {
                        $stream.Line = $null
                        break
                    }
                    if ($visible) {
                        [Console]::Write($clearLine)
                        $visible = $false
                    }
                    $stream.Writer.WriteLine($line)
                    $stream.Line = $stream.Reader.ReadLineAsync()
                }
            }
            if ($null -ne $streams[0].Line -or $null -ne $streams[1].Line) {
                [Console]::Write($clearLine)
                [Console]::ForegroundColor = $colors[$frame]
                [Console]::Write($frames[$frame])
                [Console]::ResetColor()
                [Console]::Write(' Compiling xdDis...')
                $visible = $true
                $frame = ($frame + 1) % $frames.Count
                Start-Sleep -Milliseconds 120
            }
        }
        $process.WaitForExit()
        $exitCode = $process.ExitCode
    } finally {
        if ($visible) {
            [Console]::Write($clearLine)
        }
        if (-not $process.HasExited) {
            $process.Kill($true)
        }
        $process.Dispose()
    }
    if ($exitCode -eq 0) {
        [Console]::ForegroundColor = [ConsoleColor]::Green
        [Console]::Write($frames[1])
        [Console]::ResetColor()
        [Console]::WriteLine(' xdDis build complete')
    }
    exit $exitCode
} finally {
    Pop-Location
}
