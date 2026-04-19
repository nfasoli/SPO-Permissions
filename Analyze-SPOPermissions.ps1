#Requires -Modules PnP.PowerShell
<#
.SYNOPSIS
    Analisi permessi "anomali" su tutte le Site Collections di un tenant SharePoint Online.

.DESCRIPTION
    Lo script si connette UNA SOLA VOLTA all'Admin Center e da lì analizza
    tutte le site collections tramite CSOM/PnP, senza riconnettersi sito per sito.
    Rileva:
      1. Eredità interrotta (unique permissions) su liste/librerie
      2. Utenti esterni/guest con accesso diretto
      3. Condivisione esterna abilitata sul sito (SharingCapability)
      4. Gruppi SPO non standard
      5. Permessi diretti su utenti (non tramite gruppo)

    Output: CSV esportabile con tutti i dettagli.

.PARAMETER TenantAdminUrl
    URL dell'Admin Center (es. https://contoso-admin.sharepoint.com)

.PARAMETER ClientId
    Client ID dell'App Registration PnP PowerShell in Entra ID.

.PARAMETER OutputPath
    Percorso del file CSV. Default: .\SPO_PermissionsReport_<data>.csv

.PARAMETER ExcludeSystemSites
    Esclude siti di sistema. Default: $true

.EXAMPLE
    .\Analyze-SPOPermissions.ps1 `
        -TenantAdminUrl "https://contoso-admin.sharepoint.com" `
        -ClientId "3dc8f18f-fe5c-4ec1-8e72-a6xxxxxxxx"

.NOTES
    Richiede PnP.PowerShell >= 2.x  →  Install-Module PnP.PowerShell -Force
    Una sola autenticazione interattiva (browser) per l'intera esecuzione.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TenantAdminUrl,

    [Parameter(Mandatory = $true)]
    [string]$ClientId,

    [Parameter(Mandatory = $true)]
    [string]$Tenant,              # es. societadolce2.onmicrosoft.com

    [Parameter(Mandatory = $false)]
    [string]$CertificatePath = "",     # es. C:\certs\PnP.Sharepoint.pfx

    [Parameter(Mandatory = $false)]
    [string]$CertificatePassword = "",  # lascia vuoto se il pfx non ha password

    [Parameter(Mandatory = $false)]
    [string]$Thumbprint = "",           # alternativa al pfx: thumbprint dal Windows Certificate Store

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ".\SPO_PermissionsReport_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv",

    [Parameter(Mandatory = $false)]
    [bool]$ExcludeSystemSites = $true
)

# ─────────────────────────────────────────────
# CONFIGURAZIONE
# ─────────────────────────────────────────────

$SystemSitePatterns = @(
    "-my\.sharepoint\.com",
    "/portals/hub",
    "/sites/appcatalog",
    "/sites/contentTypeHub",
    "/sites/CompliancePolicyCenter",
    "/sites/Search"
)

# Domini interni: lascia vuoto per usare solo il pattern #ext#
# Esempio: $InternalDomains = @("contoso.com", "contoso.onmicrosoft.com")
$InternalDomains = @()

# ─────────────────────────────────────────────
# FUNZIONI DI SUPPORTO
# ─────────────────────────────────────────────

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "HH:mm:ss"
    $color = switch ($Level) {
        "INFO"    { "Cyan" }
        "WARN"    { "Yellow" }
        "ERROR"   { "Red" }
        "SUCCESS" { "Green" }
        default   { "White" }
    }
    Write-Host "[$ts] [$Level] $Message" -ForegroundColor $color
}

function Is-ExternalUser {
    param([string]$LoginName, [string]$Email)
    if ($LoginName -match "#ext#")         { return $true }
    if ($LoginName -match "urn:spo:guest") { return $true }
    if ($LoginName -match "^urn:spo:anon") { return $true }
    if ($InternalDomains.Count -gt 0 -and $Email -match "@") {
        $domain = ($Email -split "@")[1]
        if ($domain -notin $InternalDomains) { return $true }
    }
    return $false
}

function Is-NonStandardGroup {
    param([string]$GroupTitle, [string]$SiteTitle)
    if ($GroupTitle -match "^SharingLinks\.") { return $false }
    $standard = @(
        "$SiteTitle Owners",
        "$SiteTitle Members",
        "$SiteTitle Visitors",
        "Excel Services Viewers"
    )
    foreach ($s in $standard) {
        if ($GroupTitle -eq $s) { return $false }
    }
    return $true
}

function Get-AnomalyLabel {
    param([string]$Type)
    switch ($Type) {
        "UniquePermissions"    { "Eredita interrotta (unique permissions)" }
        "ExternalUser"         { "Utente esterno/guest" }
        "AnonymousSharing"     { "Condivisione esterna abilitata" }
        "NonStandardGroup"     { "Gruppo SPO non standard" }
        "DirectUserPermission" { "Permesso diretto su utente" }
        default                { $Type }
    }
}

# ─────────────────────────────────────────────
# RACCOLTA RISULTATI
# ─────────────────────────────────────────────

$Results = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-Finding {
    param(
        [string]$SiteUrl,
        [string]$SiteTitle,
        [string]$ObjectType,
        [string]$ObjectUrl,
        [string]$ObjectTitle,
        [string]$AnomalyType,
        [string]$AnomalyLabel = "",   # opzionale: sovrascrive il label automatico
        [string]$Principal,
        [string]$Permission,
        [string]$Detail
    )
    $label = if ($AnomalyLabel -ne "") { $AnomalyLabel } else { Get-AnomalyLabel -Type $AnomalyType }
    $Results.Add([PSCustomObject]@{
        SiteUrl      = $SiteUrl
        SiteTitle    = $SiteTitle
        ObjectType   = $ObjectType
        ObjectUrl    = $ObjectUrl
        ObjectTitle  = $ObjectTitle
        AnomalyType  = $AnomalyType
        AnomalyLabel = $label
        Principal    = $Principal
        Permission   = $Permission
        Detail       = $Detail
        ScannedAt    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    })
}

# ─────────────────────────────────────────────
# ANALISI SINGOLO SITO
# Usa la connessione PnP attiva — nessun nuovo login
# ─────────────────────────────────────────────

function Analyze-Site {
    param(
        [string]$SiteUrl,
        [string]$SiteTitle,
        [string]$SharingCapability
    )

    # ── 3. CONDIVISIONE ESTERNA ──
    # Dato già disponibile dall'elenco tenant, zero chiamate aggiuntive
    if ($SharingCapability -in @(
            "ExternalUserAndGuestSharing",
            "ExternalUserSharingOnly",
            "ExistingExternalUserSharingOnly")) {
        Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
            -ObjectType "Site" -ObjectUrl $SiteUrl -ObjectTitle $SiteTitle `
            -AnomalyType "AnonymousSharing" -Principal "-" -Permission "-" `
            -Detail "SharingCapability: $SharingCapability"
    }

    # ── Connessione al contesto del sito specifico ──
    # Usiamo Connect-PnPOnline con -Interactive: PnP riutilizza il token
    # cached in memoria (MSAL cache) senza aprire il browser di nuovo.
    try {
        $siteConnectParams = @{
            Url      = $SiteUrl
            ClientId = $ClientId
            Tenant   = $Tenant
        }
        if ($Thumbprint -ne "") {
            $siteConnectParams.Thumbprint = $Thumbprint
        } elseif ($CertificatePath -ne "") {
            $siteConnectParams.CertificatePath = $CertificatePath
            if ($CertificatePassword -ne "") {
                $siteConnectParams.CertificatePassword = (ConvertTo-SecureString $CertificatePassword -AsPlainText -Force)
            }
        }
        Connect-PnPOnline @siteConnectParams -ErrorAction Stop
    } catch {
        Write-Log "  Impossibile accedere a $SiteUrl : $_" "ERROR"
        return
    }

    try {
        # ── Web ──
        $web = Get-PnPWeb -Includes RoleAssignments, Title

        foreach ($ra in $web.RoleAssignments) {
            try {
                $ra.EnsureProperties(@(
                    "Member", "RoleDefinitionBindings",
                    "Member.LoginName", "Member.Title", "Member.PrincipalType"
                ))
            } catch { continue }

            $mTitle = $ra.Member.Title
            $mLogin = $ra.Member.LoginName
            $mType  = $ra.Member.PrincipalType   # 1=User, 4=AADGroup, 8=SPGroup
            $perms  = ($ra.RoleDefinitionBindings | ForEach-Object { $_.Name }) -join "; "

            if ($mType -eq 1) {
                # ── 2. UTENTE ESTERNO ──
                if (Is-ExternalUser -LoginName $mLogin -Email $mLogin) {
                    Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                        -ObjectType "Site" -ObjectUrl $SiteUrl -ObjectTitle $SiteTitle `
                        -AnomalyType "ExternalUser" -Principal $mTitle `
                        -Permission $perms -Detail $mLogin
                }
                # ── 5. PERMESSO DIRETTO ──
                Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                    -ObjectType "Site" -ObjectUrl $SiteUrl -ObjectTitle $SiteTitle `
                    -AnomalyType "DirectUserPermission" -Principal $mTitle `
                    -Permission $perms -Detail $mLogin
            }

            if ($mType -eq 8) {
                # ── 4. GRUPPO NON STANDARD ──
                if (Is-NonStandardGroup -GroupTitle $mTitle -SiteTitle $SiteTitle) {
                    Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                        -ObjectType "Site" -ObjectUrl $SiteUrl -ObjectTitle $SiteTitle `
                        -AnomalyType "NonStandardGroup" -Principal $mTitle `
                        -Permission $perms -Detail $mLogin
                }
                # Controlla membri per esterni
                try {
                    $gMembers = Get-PnPGroupMember -Group $mTitle -ErrorAction SilentlyContinue
                    foreach ($gm in $gMembers) {
                        if (Is-ExternalUser -LoginName $gm.LoginName -Email $gm.Email) {
                            Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                                -ObjectType "Site" -ObjectUrl $SiteUrl -ObjectTitle $SiteTitle `
                                -AnomalyType "ExternalUser" `
                                -Principal "$($gm.Title) [in: $mTitle]" `
                                -Permission $perms -Detail $gm.LoginName
                        }
                    }
                } catch { <# gruppo non accessibile, skip #> }
            }
        }

        # ── Liste / Librerie ──
        $lists = Get-PnPList -Includes HasUniqueRoleAssignments, RoleAssignments, Title, DefaultViewUrl, Hidden `
                              -ErrorAction SilentlyContinue

        $listCount = 0
        foreach ($list in $lists) {
            if ($list.Hidden) { continue }
            $listCount++
            # DefaultViewUrl è già un path relativo al tenant (es. /sites/Kaplasrl/MyLib/Forms/AllItems.aspx)
            # Estraiamo solo il path della libreria senza /Forms/...
            $relPath = $list.DefaultViewUrl -replace '/Forms/AllItems\.aspx$', '' -replace '/Forms/[^/]+$', ''
            # Ricaviamo la base tenant dall'URL del sito
            $tenantBase = $SiteUrl -replace '(https://[^/]+).*', '$1'
            $listUrl = $tenantBase + $relPath

            if ($list.HasUniqueRoleAssignments) {
                # ── 1. EREDITA INTERROTTA ──
                Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                    -ObjectType "List/Library" -ObjectUrl $listUrl -ObjectTitle $list.Title `
                    -AnomalyType "UniquePermissions" -Principal "-" -Permission "-" `
                    -Detail "Permessi unici su: '$($list.Title)'"

                # ── Dettaglio permessi: ricarica i RoleAssignments via CSOM esplicito ──
                try {
                    # Recupera la lista fresca con i RoleAssignments idratati
                    $ctx = Get-PnPContext
                    $raCollection = $list.RoleAssignments
                    $ctx.Load($raCollection)
                    $ctx.ExecuteQuery()

                    foreach ($ra in $raCollection) {
                        $ctx.Load($ra.Member)
                        $ctx.Load($ra.RoleDefinitionBindings)
                        $ctx.ExecuteQuery()

                        $mTitle = $ra.Member.Title
                        $mLogin = $ra.Member.LoginName
                        $mType  = $ra.Member.PrincipalType   # 1=User, 4=AADGroup, 8=SPGroup
                        $perms  = ($ra.RoleDefinitionBindings `
                                    | Where-Object { $_.Name -ne "Limited Access" } `
                                    | ForEach-Object { $_.Name }) -join "; "

                        # Salta il ruolo "Limited Access" puro (accesso implicito da sottocartelle)
                        if ([string]::IsNullOrEmpty($perms)) { continue }

                        $principalType = switch ($mType) {
                            1 { "Utente" }
                            4 { "Gruppo AAD" }
                            8 { "Gruppo SPO" }
                            default { "($mType)" }
                        }

                        # Sempre: logga ogni principal con i suoi permessi effettivi
                        Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                            -ObjectType "List/Library" -ObjectUrl $listUrl -ObjectTitle $list.Title `
                            -AnomalyType "UniquePermissions_Detail" `
                            -AnomalyLabel "Dettaglio permessi unici" `
                            -Principal "$mTitle [$principalType]" `
                            -Permission $perms -Detail $mLogin

                        # Anomalie specifiche aggiuntive
                        if ($mType -eq 1) {
                            if (Is-ExternalUser -LoginName $mLogin -Email $mLogin) {
                                Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                                    -ObjectType "List/Library" -ObjectUrl $listUrl -ObjectTitle $list.Title `
                                    -AnomalyType "ExternalUser" -Principal $mTitle `
                                    -Permission $perms -Detail $mLogin
                            }
                            Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                                -ObjectType "List/Library" -ObjectUrl $listUrl -ObjectTitle $list.Title `
                                -AnomalyType "DirectUserPermission" -Principal $mTitle `
                                -Permission $perms -Detail $mLogin
                        }
                        if ($mType -eq 8 -and (Is-NonStandardGroup -GroupTitle $mTitle -SiteTitle $SiteTitle)) {
                            Add-Finding -SiteUrl $SiteUrl -SiteTitle $SiteTitle `
                                -ObjectType "List/Library" -ObjectUrl $listUrl -ObjectTitle $list.Title `
                                -AnomalyType "NonStandardGroup" -Principal $mTitle `
                                -Permission $perms -Detail $mLogin
                        }
                    }
                } catch {
                    Write-Log "    Impossibile leggere permessi di '$($list.Title)': $_" "WARN"
                }
            }
        }

        Write-Log "  OK — $listCount liste analizzate" "SUCCESS"

    } catch {
        Write-Log "  ERRORE analisi $SiteUrl : $_" "ERROR"
    }
}

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

Write-Log "=======================================" "INFO"
Write-Log " SPO Permission Anomaly Scanner" "INFO"
Write-Log " Tenant: $TenantAdminUrl" "INFO"
Write-Log "=======================================" "INFO"

# ── UNICA autenticazione — Admin Center ──
Write-Log "Autenticazione App-Only con certificato..." "INFO"
try {
    $connectParams = @{
        Url      = $TenantAdminUrl
        ClientId = $ClientId
        Tenant   = $Tenant
    }
    if ($Thumbprint -ne "") {
        $connectParams.Thumbprint = $Thumbprint
    } elseif ($CertificatePath -ne "") {
        $connectParams.CertificatePath = $CertificatePath
        if ($CertificatePassword -ne "") {
            $connectParams.CertificatePassword = (ConvertTo-SecureString $CertificatePassword -AsPlainText -Force)
        }
    } else {
        throw "Specificare -Thumbprint oppure -CertificatePath"
    }
    Connect-PnPOnline @connectParams
    Write-Log "Connesso!" "SUCCESS"
} catch {
    Write-Log "Errore di connessione: $_" "ERROR"
    exit 1
}

# ── Elenco siti ──
Write-Log "Recupero site collections..." "INFO"
try {
    $allSites = Get-PnPTenantSite -IncludeOneDriveSites:$false -ErrorAction Stop `
                | Where-Object { $_.Status -eq "Active" }

    if ($ExcludeSystemSites) {
        $allSites = $allSites | Where-Object {
            $url  = $_.Url
            $skip = $false
            foreach ($p in $SystemSitePatterns) {
                if ($url -match $p) { $skip = $true; break }
            }
            -not $skip
        }
    }
    Write-Log "Siti da analizzare: $($allSites.Count)" "SUCCESS"
} catch {
    Write-Log "Errore nel recupero siti: $_" "ERROR"
    exit 1
}

# ── Analisi ──
$i = 0
foreach ($site in $allSites) {
    $i++
    $pct = [math]::Round(($i / $allSites.Count) * 100)
    Write-Progress -Activity "SPO Permission Scanner" `
                   -Status "[$i/$($allSites.Count)] $($site.Title)" `
                   -PercentComplete $pct

    Write-Log "[$i/$($allSites.Count)] $($site.Title) — $($site.Url)" "INFO"

    Analyze-Site `
        -SiteUrl           $site.Url `
        -SiteTitle         $site.Title `
        -SharingCapability $site.SharingCapability
}

Write-Progress -Activity "SPO Permission Scanner" -Completed

# ── Export ──
Write-Log "=======================================" "INFO"
Write-Log "Anomalie trovate: $($Results.Count)" "SUCCESS"

if ($Results.Count -gt 0) {
    $Results | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8 -Delimiter ";"
    Write-Log "CSV salvato in: $OutputPath" "SUCCESS"

    Write-Log "" "INFO"
    Write-Log "─── RIEPILOGO PER TIPO ───" "INFO"
    $Results | Group-Object AnomalyType | Sort-Object Count -Descending | ForEach-Object {
        Write-Log "  $(Get-AnomalyLabel $_.Name): $($_.Count)" "WARN"
    }
    Write-Log "" "INFO"
    Write-Log "─── TOP 10 SITI ───" "INFO"
    $Results | Group-Object SiteTitle | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object {
        Write-Log "  $($_.Name): $($_.Count) anomalie" "WARN"
    }
} else {
    Write-Log "Nessuna anomalia rilevata." "SUCCESS"
}

Write-Log "=======================================" "INFO"
Write-Log "Completato." "SUCCESS"