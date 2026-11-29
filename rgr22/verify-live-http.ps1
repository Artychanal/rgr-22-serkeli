param(
    [string]$MavenCache,
    [switch]$SkipCompile,
    [string]$Tests = 'Rgr22AccessControlTest,Rgr22HardenedMvcTest,Rgr22LiveHttpStateTest,Rgr22VulnerablePrivilegeTest,MissingFunctionACUsersTest,ProfileUploadRetrievalTest'
)
$ErrorActionPreference = 'Stop'
$taskRepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $MavenCache) {
    $taskAdjacentCache = Join-Path (Split-Path $taskRepoRoot -Parent) '.maven-cache'
    if ($env:MAVEN_USER_HOME) { $MavenCache = $env:MAVEN_USER_HOME }
    elseif (Test-Path -LiteralPath $taskAdjacentCache) { $MavenCache = $taskAdjacentCache }
    else { $MavenCache = Join-Path $env:USERPROFILE '.m2' }
}
$taskCacheRoot = (Resolve-Path -LiteralPath $MavenCache).Path.TrimEnd('\', '/')
Push-Location $taskRepoRoot
try {
    if (-not $SkipCompile) {
        $taskOldMavenOpts = $env:MAVEN_OPTS
        try {
            $env:MAVEN_OPTS = "$taskOldMavenOpts -Dmaven.user.home=`"$taskCacheRoot`""
            & .\mvnw.cmd -o -B -ntp "-Dmaven.repo.local=$taskCacheRoot/repository" test-compile
            if ($LASTEXITCODE -ne 0) { throw 'Test compilation failed.' }
        } finally { $env:MAVEN_OPTS = $taskOldMavenOpts }
    }
    $taskMaven = Get-ChildItem -LiteralPath (Join-Path $taskCacheRoot 'wrapper/dists') -Recurse -File -Filter 'mvn' |
        Where-Object { $_.FullName.Replace('\', '/').EndsWith('/apache-maven-3.9.9/bin/mvn') } |
        Select-Object -First 1
    if (-not $taskMaven) { throw 'Maven Wrapper 3.9.9 is missing from the supplied cache.' }
    $taskRelativeMaven = $taskMaven.FullName.Substring($taskCacheRoot.Length).Replace('\', '/')
    $taskOutput = Join-Path $taskRepoRoot 'target/rgr22-live-http'
    New-Item -ItemType Directory -Force -Path $taskOutput | Out-Null
    & docker run --rm --network none --pull=never `
        -v "${taskRepoRoot}:/workspace" -v "${taskCacheRoot}:/m2" -w /workspace `
        eclipse-temurin:25-jdk-noble sh "/m2$taskRelativeMaven" `
        -o -B -ntp '-Dmaven.repo.local=/m2/repository' "-Dtest=$Tests" surefire:test `
        2>&1 | Tee-Object -FilePath (Join-Path $taskOutput 'maven.log')
    if ($LASTEXITCODE -ne 0) { throw 'Container HTTP/state regression failed; inspect target/rgr22-live-http/maven.log.' }
} finally { Pop-Location }
