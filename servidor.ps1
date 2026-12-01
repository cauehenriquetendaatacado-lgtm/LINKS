$ErrorActionPreference = 'Stop'
$root   = Split-Path -Parent $MyInvocation.MyCommand.Path
$target = 'https://painel.ksecurity.com.br'
$port   = 8080
$log    = Join-Path $root 'servidor.log'

$handler = {
    param($ctx, $root, $target, $listener, $state)
    $res = $ctx.Response
    try {
        $req = $ctx.Request
        $p = $req.Url.PathAndQuery
        $path = $req.Url.AbsolutePath
        if ($path -eq '/' -or $path -eq '/painel.html') {
            $b = [IO.File]::ReadAllBytes((Join-Path $root 'painel.html'))
            $res.ContentType = 'text/html; charset=utf-8'
            $res.Headers.Add('Cache-Control', 'no-store')
            $res.OutputStream.Write($b, 0, $b.Length)
        }
        elseif ($path -like '/api/*') {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $w = [Net.HttpWebRequest]::Create($target + $p)
            $w.Method = $req.HttpMethod
            $w.Timeout = 20000
            $auth = $req.Headers['Authorization']
            if ($auth) { $w.Headers['Authorization'] = $auth }
            $acc = $req.Headers['Accept']
            if ($acc) { $w.Accept = $acc }
            if ($req.ContentType) { $w.ContentType = $req.ContentType }
            if ($req.HasEntityBody) {
                $ms = New-Object IO.MemoryStream
                $req.InputStream.CopyTo($ms)
                $bb = $ms.ToArray()
                $w.ContentLength = $bb.Length
                $s = $w.GetRequestStream()
                $s.Write($bb, 0, $bb.Length)
                $s.Close()
            }
            try { $r = $w.GetResponse() }
            catch [Net.WebException] {
                if ($_.Exception.Response) { $r = $_.Exception.Response } else { throw }
            }
            $res.StatusCode = [int]$r.StatusCode
            $res.ContentType = $r.ContentType
            $r.GetResponseStream().CopyTo($res.OutputStream)
            $r.Close()
        }
        elseif ($path -eq '/pc') {
            $sys = $env:SystemRoot + '\System32\'

            # --- rota padrao / gateway (PowerShell) ---
            $gw = $null; $ifx = $null
            try {
                $rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
                $gw = $rt.NextHop; $ifx = $rt.InterfaceIndex
            } catch {}

            # --- placa de rede em uso (.NET, rapido e sem modulos) ---
            $nics = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
            $nic = $null
            if ($ifx) {
                foreach ($n in $nics) {
                    try { if ($n.GetIPProperties().GetIPv4Properties().Index -eq $ifx) { $nic = $n; break } } catch {}
                }
            }
            if (-not $nic) {
                foreach ($n in $nics) {
                    $tp = [string]$n.NetworkInterfaceType
                    if ($n.OperationalStatus -ne 'Up' -or $tp -eq 'Loopback' -or $tp -eq 'Tunnel') { continue }
                    foreach ($g in $n.GetIPProperties().GatewayAddresses) {
                        if ($g.Address.AddressFamily -eq 'InterNetwork' -and $g.Address.ToString() -ne '0.0.0.0') { $nic = $n; $gw = $g.Address.ToString(); break }
                    }
                    if ($nic) { break }
                }
            }

            # --- ping.exe (CMD) em paralelo: gateway, Google, Cloudflare ---
            $alvos = @(@('Gateway', $gw), @('Google 8.8.8.8', '8.8.8.8'), @('Cloudflare 1.1.1.1', '1.1.1.1'))
            $procs = foreach ($x in $alvos) {
                $pr = $null
                if ($x[1] -and $x[1] -ne '0.0.0.0' -and $x[1] -match '^\d{1,3}(\.\d{1,3}){3}$') {
                    $psi = New-Object Diagnostics.ProcessStartInfo ($sys + 'ping.exe'), "-n 3 -w 1000 $($x[1])"
                    $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
                    $pr = [Diagnostics.Process]::Start($psi)
                }
                [pscustomobject]@{ n = $x[0]; a = $x[1]; p = $pr }
            }

            # --- nslookup.exe (CMD) ao mesmo tempo, sem usar o cache do Windows ---
            $dnsP = $null
            try {
                $psi2 = New-Object Diagnostics.ProcessStartInfo ($sys + 'nslookup.exe'), '-timeout=2 www.google.com'
                $psi2.RedirectStandardOutput = $true; $psi2.UseShellExecute = $false; $psi2.CreateNoWindow = $true
                $dnsP = [Diagnostics.Process]::Start($psi2)
            } catch {}

            $ping = foreach ($x in $procs) {
                $lat = $null; $loss = 100
                if ($x.p) {
                    $o = $x.p.StandardOutput.ReadToEnd(); $x.p.WaitForExit()
                    if ($o -match '\((\d+)%') { $loss = [int]$Matches[1] }
                    if ($loss -lt 100) {
                        # linha final "Minimo/Maximo/Media" em qualquer idioma: pega o ultimo valor em ms
                        $ult = $o -split "`n" | Where-Object { $_ -match '\d+\s*ms' } | Select-Object -Last 1
                        if ($ult) {
                            $mm = [regex]::Matches($ult, '(\d+)\s*ms')
                            if ($mm.Count -ge 3) { $lat = [int]$mm[$mm.Count - 1].Groups[1].Value }
                        }
                    }
                }
                [pscustomobject]@{ n = $x.n; a = $x.a; ms = $lat; loss = $loss }
            }

            # --- DNS ---
            $dns = $null
            if ($dnsP) {
                try {
                    $o2 = $dnsP.StandardOutput.ReadToEnd(); $dnsP.WaitForExit()
                    if ([regex]::Matches($o2, '\d{1,3}(\.\d{1,3}){3}').Count -ge 2) {
                        $dns = [int]($dnsP.ExitTime - $dnsP.StartTime).TotalMilliseconds
                    }
                } catch {}
            }
            if ($null -eq $dns) {
                try { $sw = [Diagnostics.Stopwatch]::StartNew(); [void](Resolve-DnsName 'www.google.com' -Type A -DnsOnly -ErrorAction Stop); $dns = [int]$sw.ElapsedMilliseconds } catch {}
            }

            # --- contadores da placa (download/upload do PC) ---
            $ad = $null
            if ($nic) {
                try {
                    $st = $nic.GetIPv4Statistics()
                    $ip = $null
                    foreach ($u in $nic.GetIPProperties().UnicastAddresses) {
                        if ($u.Address.AddressFamily -eq 'InterNetwork') { $ip = $u.Address.ToString(); break }
                    }
                    $sp = [double]$nic.Speed
                    if ($sp -ge 1000000000) { $spt = ('{0:0.#} Gbps' -f ($sp / 1e9)) }
                    elseif ($sp -gt 0) { $spt = ('{0:0.#} Mbps' -f ($sp / 1e6)) }
                    else { $spt = '' }
                    $ad = [pscustomobject]@{ name = $nic.Name; speed = $spt; status = [string]$nic.OperationalStatus; ip = $ip; rx = [double]$st.BytesReceived; tx = [double]$st.BytesSent }
                } catch {}
            }

            $j = [pscustomobject]@{ t = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); gw = $gw; ping = @($ping); dns = $dns; ad = $ad } | ConvertTo-Json -Depth 4 -Compress
            $b = [Text.Encoding]::UTF8.GetBytes($j)
            $res.ContentType = 'application/json; charset=utf-8'
            $res.OutputStream.Write($b, 0, $b.Length)
        }
        elseif ($path -eq '/presence') {
            $q = $req.QueryString
            $id = [string]$q['id']
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            if ($id -match '^[A-Za-z0-9]{6,40}$') {
                $ipA = $req.RemoteEndPoint.Address
                $ip = $ipA.ToString()
                if ($ip -eq '::1') { $ip = '127.0.0.1' }
                $c = $state.clients[$id]
                if ([string]$q['bye'] -eq '1') {
                    if ($c) { $c.bye = $true; $state.clients[$id] = $c }
                }
                else {
                    if (-not $c) {
                        $hn = ''
                        try { $hn = ([Net.Dns]::GetHostEntry($ipA)).HostName.Split('.')[0] } catch {}
                        $c = @{ id = $id; first = $now; host = $hn; name = '' }
                    }
                    $nm = [string]$q['name']
                    if ($nm.Length -gt 30) { $nm = $nm.Substring(0, 30) }
                    $vw = [string]$q['view']
                    if ($vw -ne 'pc') { $vw = 'links' }
                    $c.ip = $ip; $c.name = $nm; $c.view = $vw; $c.last = $now; $c.bye = $false
                    $state.clients[$id] = $c
                }
            }
            $snap = @()
            [Threading.Monitor]::Enter($state.clients.SyncRoot)
            try { $snap = @($state.clients.Values) } finally { [Threading.Monitor]::Exit($state.clients.SyncRoot) }
            $list = @()
            foreach ($c2 in $snap) {
                if (($now - $c2.last) -gt 43200000) { $state.clients.Remove($c2.id); continue }
                $list += [pscustomobject]@{ id = $c2.id; name = $c2.name; host = $c2.host; ip = $c2.ip; view = $c2.view; first = $c2.first; last = $c2.last; bye = [bool]$c2.bye }
            }
            $j = [pscustomobject]@{ t = $now; lan = [bool]$state.lan; urls = @($state.urls); clients = @($list) } | ConvertTo-Json -Depth 4 -Compress
            $b = [Text.Encoding]::UTF8.GetBytes($j)
            $res.ContentType = 'application/json; charset=utf-8'
            $res.OutputStream.Write($b, 0, $b.Length)
        }
        elseif ($path -eq '/stop') {
            $ra = $req.RemoteEndPoint.Address.ToString()
            if ($ra -eq '127.0.0.1' -or $ra -eq '::1') {
                $b = [Text.Encoding]::UTF8.GetBytes('ok')
                $res.OutputStream.Write($b, 0, $b.Length)
                try { $res.OutputStream.Close() } catch {}
                $listener.Stop()
            }
            else { $res.StatusCode = 403 }
        }
        else { $res.StatusCode = 404 }
    }
    catch {
        try { Add-Content -Path (Join-Path $root 'servidor.log') -Value ((Get-Date -Format 's') + ' ' + $_.Exception.Message) } catch {}
        try { $m = [Text.Encoding]::UTF8.GetBytes($_.Exception.Message); $res.StatusCode = 502; $res.OutputStream.Write($m, 0, $m.Length) } catch {}
    }
    finally { try { $res.OutputStream.Close() } catch {} }
}

$state = [hashtable]::Synchronized(@{ clients = [hashtable]::Synchronized(@{}); lan = $false; urls = @() })
try {
    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add("http://+:$port/")
    $listener.Start()
    $state.lan = $true
} catch {
    try {
        $listener = New-Object Net.HttpListener
        $listener.Prefixes.Add("http://localhost:$port/")
        $listener.Start()
    } catch {
        Add-Content -Path $log -Value ((Get-Date -Format 's') + " nao foi possivel abrir a porta $port (ja em uso?): " + $_.Exception.Message)
        exit 1
    }
}
try {
    $urls = @()
    foreach ($a in [Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName())) {
        $t = $a.ToString()
        if ($a.AddressFamily -eq 'InterNetwork' -and -not $t.StartsWith('127.') -and -not $t.StartsWith('169.254.')) { $urls += "http://$($t):$port/" }
    }
    $state.urls = $urls
} catch {}

$pool = [runspacefactory]::CreateRunspacePool(1, 16)
$pool.Open()
try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $ps = [powershell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($handler).AddArgument($ctx).AddArgument($root).AddArgument($target).AddArgument($listener).AddArgument($state)
        [void]$ps.BeginInvoke()
    }
} catch {}
