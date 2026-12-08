param(
    [Parameter(Mandatory = $true)][string]$ClientCsv,
    [Parameter(Mandatory = $true)][string]$ServerCsv,
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [int]$ExpectedSamples = 10
)

# Ölçüm dosyaları değiştirilmez; eşleşmiş ham kayıt ve ortalamalar ayrı üretilir.
$ErrorActionPreference = 'Stop'
$invariant = [Globalization.CultureInfo]::InvariantCulture
$methods = @('RSA-2048', 'DH-2048', 'ECDH-P256', 'ML-KEM-768')
if ($ExpectedSamples -lt 1) { throw 'Beklenen ölçüm sayısı en az 1 olmalı.' }
$clientRows = @(Import-Csv -LiteralPath $ClientCsv -Encoding UTF8)
$serverRows = @(Import-Csv -LiteralPath $ServerCsv -Encoding UTF8)
if ($clientRows.Count -ne $methods.Count * $ExpectedSamples) {
    throw 'İstemci dosyasında her yöntem için beklenen sayıda MEASURED kaydı olmalı.'
}

function Get-ConnectionKey($row) {
    # NUL oda adında kullanılamaz; yöntem/IP:port/oda birleşimi belirsizlik yaratmaz.
    return $row.method + [char]0 + $row.connection_id + [char]0 + $row.room
}

function Get-Duration($row, [string]$column) {
    $value = [decimal]::Parse($row.$column, $invariant)
    if ($value -lt 0) { throw "Negatif süre: $column" }
    return $value
}

function Get-ByteCount($row, [string]$column) {
    $value = [long]::Parse($row.$column, $invariant)
    if ($value -lt 0) { throw "Negatif byte sayısı: $column" }
    return $value
}

# Sunucu ısınmaları UNCLASSIFIED yazar; yalnızca MEASURED istemciyle eşleşenler seçilir.
$serverByConnection = @{}
foreach ($row in $serverRows) {
    if ($row.side -ne 'server' -or $row.phase -ne 'UNCLASSIFIED') {
        throw 'Sunucu satırının taraf veya aşama etiketi geçersiz.'
    }
    $key = Get-ConnectionKey $row
    if ($serverByConnection.ContainsKey($key)) { throw 'Yinelenen sunucu bağlantısı var.' }
    $serverByConnection[$key] = $row
}

$seen = @{}
$counts = @{}
$paired = foreach ($client in $clientRows) {
    if ($client.side -ne 'client' -or $client.phase -ne 'MEASURED' -or $client.method -notin $methods) {
        throw 'İstemci dosyasında ölçüm dışı veya bilinmeyen yöntemli kayıt var.'
    }
    $key = Get-ConnectionKey $client
    if ($seen.ContainsKey($key)) { throw 'Yinelenen istemci bağlantısı var.' }
    $seen[$key] = $true
    if (!$serverByConnection.ContainsKey($key)) { throw 'Ölçüme karşılık gelen sunucu satırı bulunamadı.' }
    $server = $serverByConnection[$key]
    $sent = Get-ByteCount $client 'sent_bytes'
    $received = Get-ByteCount $client 'received_bytes'
    $network = Get-ByteCount $client 'network_bytes'
    if ($sent -ne (Get-ByteCount $server 'received_bytes') -or
        $received -ne (Get-ByteCount $server 'sent_bytes') -or
        $network -ne $sent + $received -or $network -ne (Get-ByteCount $server 'network_bytes')) {
        throw 'İstemci ve sunucu byte sayaçları eşleşmedi.'
    }
    $clientKeygen = Get-Duration $client 'keygen_ms'
    $serverKeygen = Get-Duration $server 'keygen_ms'
    $clientExchange = Get-Duration $client 'exchange_ms'
    $serverExchange = Get-Duration $server 'exchange_ms'
    if ($clientExchange -lt $clientKeygen -or $serverExchange -lt $serverKeygen) {
        throw 'Anahtar üretimi el sıkışma süresini aşıyor.'
    }
    $counts[$client.method] = 1 + $counts[$client.method]
    [PSCustomObject][ordered]@{
        method = $client.method
        repetition = $counts[$client.method]
        connection_id = $client.connection_id
        room = $client.room
        client_timestamp = $client.timestamp
        server_timestamp = $server.timestamp
        client_keygen_ms = $clientKeygen
        server_keygen_ms = $serverKeygen
        client_exchange_ms = $clientExchange
        server_exchange_ms = $serverExchange
        sent_bytes = $sent
        received_bytes = $received
        network_bytes = $network
    }
}

foreach ($method in $methods) {
    if ($counts[$method] -ne $ExpectedSamples) { throw "$method için tam $ExpectedSamples kayıt gerekli." }
}
$metricColumns = @('client_keygen_ms', 'server_keygen_ms', 'client_exchange_ms', 'server_exchange_ms', 'network_bytes')
$averages = foreach ($method in $methods) {
    $group = @($paired | Where-Object method -eq $method)
    $result = [ordered]@{method = $method; samples = $group.Count}
    foreach ($column in $metricColumns) {
        # Aritmetik ortalama yalnızca eşleşmiş 10 ham değerin toplamı / 10'dur.
        $total = [decimal]0
        foreach ($row in $group) { $total += $row.$column }
        $result['mean_' + $column] = ($total / $group.Count).ToString('F6', $invariant)
    }
    [PSCustomObject]$result
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
# Export-Csv'den önce sayısal metinler noktalı ondalığa çevrilir; yerel ayardan etkilenmez.
$exportRows = foreach ($row in $paired) {
    $copy = [ordered]@{}
    foreach ($property in $row.PSObject.Properties) {
        $value = $property.Value
        $copy[$property.Name] = if ($value -is [decimal]) { $value.ToString('F6', $invariant) } else { $value }
    }
    [PSCustomObject]$copy
}
$exportRows | Export-Csv -LiteralPath (Join-Path $OutputDirectory 'raw.csv') -NoTypeInformation -Encoding UTF8
$averages | Export-Csv -LiteralPath (Join-Path $OutputDirectory 'averages.csv') -NoTypeInformation -Encoding UTF8
$table = @(
    '| Yöntem | n | İstemci anahtar üretimi (ms) | Sunucu anahtar üretimi (ms) | İstemci el sıkışma (ms) | Sunucu el sıkışma (ms) | Ağ toplamı (byte) |',
    '|---|---:|---:|---:|---:|---:|---:|'
)
foreach ($row in $averages) {
    $table += "| $($row.method) | $($row.samples) | $($row.mean_client_keygen_ms) | $($row.mean_server_keygen_ms) | $($row.mean_client_exchange_ms) | $($row.mean_server_exchange_ms) | $($row.mean_network_bytes) |"
}
[IO.File]::WriteAllText((Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) 'averages.md'),
    ($table -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
Write-Output "PASS: $($paired.Count) ham ölçüm eşleştirildi; ısınmalar hariç dört ortalama üretildi."
