# SPO Permission Anomaly Scanner

Script PowerShell per la scansione e il rilevamento di permessi anomali su tutte le Site Collections di un tenant SharePoint Online.

---

## Cosa fa

Lo script si connette **una sola volta** all'Admin Center tramite autenticazione App-Only (certificato) e analizza tutte le site collections senza richiedere interazione utente. Per ogni sito rileva:

| # | Anomalia | Descrizione |
|---|---|---|
| 1 | **Eredità interrotta** | Liste/librerie con `UniquePermissions` — non ereditano i permessi dal sito padre |
| 2 | **Utenti esterni/guest** | Account con `#ext#` nel login o claims guest con accesso diretto |
| 3 | **Condivisione esterna abilitata** | Siti con `SharingCapability` diverso da `Disabled` |
| 4 | **Gruppi SPO non standard** | Gruppi con nome diverso da `<Sito> Owners/Members/Visitors` |
| 5 | **Permessi diretti su utente** | Utenti con permessi assegnati direttamente, non tramite gruppo |

L'output è un file **CSV** con separatore `;` (compatibile con Excel italiano) contenente per ogni anomalia: sito, oggetto, tipo anomalia, principal coinvolto, livello di permesso e dettagli.

---

## Requisiti

- Windows PowerShell 5.1 o PowerShell 7+
- Modulo **PnP.PowerShell** >= 2.x
- Ruolo **SharePoint Administrator** o **Global Administrator** sul tenant
- **App Registration** in Entra ID con autenticazione App-Only (certificato)

---

## Installazione

### 1. Installa il modulo PnP.PowerShell

```powershell
Install-Module PnP.PowerShell -Force
```

### 2. Crea l'App Registration con certificato

Esegui questo comando **una sola volta** per registrare l'app e generare il certificato:

```powershell
$result = Register-PnPEntraIDApp `
    -ApplicationName "PnP.Sharepoint.AppOnly" `
    -Tenant "contoso.onmicrosoft.com" `
    -OutPath "C:\certs" `
    -SharePointApplicationPermissions "Sites.FullControl.All" `
    -GraphApplicationPermissions "User.ReadWrite.All" `
    -DeviceLogin

$result
```

> Il comando usa il **Device Login**: ti mostra un codice da inserire su https://microsoft.com/devicelogin.  
> Il codice viene copiato automaticamente negli appunti — cercalo lì se non lo vedi a schermo.  
> Alla fine genera i file `PnP.Sharepoint.AppOnly.pfx` e `.cer` in `C:\certs` e stampa il **ClientId**.

### 3. Dai il consenso admin (se non lo fa automaticamente)

Se il consenso non viene richiesto durante la registrazione:

1. Vai su **portal.azure.com** → **Entra ID** → **App Registrations**
2. Apri l'app appena creata → **API Permissions**
3. Clicca **Grant admin consent for _<organizzazione>_** → **Yes**

### 4. Importa il certificato nel Windows Certificate Store

```powershell
$cert = Import-PfxCertificate `
    -FilePath "C:\certs\PnP.Sharepoint.AppOnly.pfx" `
    -CertStoreLocation "Cert:\CurrentUser\My"

# Salva il thumbprint — ti servirà per lanciare lo script
$cert.Thumbprint
```

---

## Utilizzo

### Metodo consigliato — Thumbprint dal Certificate Store

```powershell
.\Analyze-SPOPermissions.ps1 `
    -TenantAdminUrl "https://contoso-admin.sharepoint.com" `
    -ClientId "<Application Client ID>" `
    -Tenant "contoso.onmicrosoft.com" `
    -Thumbprint "<Thumbprint dal Certificate Store>"
```

### Metodo alternativo — File PFX

```powershell
.\Analyze-SPOPermissions.ps1 `
    -TenantAdminUrl "https://contoso-admin.sharepoint.com" `
    -ClientId "<Application Client ID>" `
    -Tenant "contoso.onmicrosoft.com" `
    -CertificatePath "C:\certs\PnP.Sharepoint.AppOnly.pfx"
```

### Con output personalizzato

```powershell
.\Analyze-SPOPermissions.ps1 `
    -TenantAdminUrl "https://contoso-admin.sharepoint.com" `
    -ClientId "<Application Client ID>" `
    -Tenant "contoso.onmicrosoft.com" `
    -Thumbprint "<Thumbprint>" `
    -OutputPath "C:\Report\permessi_$(Get-Date -Format 'yyyyMMdd').csv"
```

### Includere anche i siti di sistema

```powershell
.\Analyze-SPOPermissions.ps1 `
    -TenantAdminUrl "https://contoso-admin.sharepoint.com" `
    -ClientId "<Application Client ID>" `
    -Tenant "contoso.onmicrosoft.com" `
    -Thumbprint "<Thumbprint>" `
    -ExcludeSystemSites $false
```

---

## Parametri

| Parametro | Obbligatorio | Default | Descrizione |
|---|---|---|---|
| `-TenantAdminUrl` | ✅ | — | URL dell'Admin Center (es. `https://contoso-admin.sharepoint.com`) |
| `-ClientId` | ✅ | — | Application (Client) ID dell'App Registration in Entra ID |
| `-Tenant` | ✅ | — | Nome del tenant (es. `contoso.onmicrosoft.com`) |
| `-Thumbprint` | ⚠️* | — | Thumbprint del certificato nel Windows Certificate Store |
| `-CertificatePath` | ⚠️* | — | Percorso al file `.pfx` (alternativa al thumbprint) |
| `-CertificatePassword` | ❌ | `""` | Password del file `.pfx` (se protetto) |
| `-OutputPath` | ❌ | `.\SPO_PermissionsReport_<data>.csv` | Percorso del CSV di output |
| `-ExcludeSystemSites` | ❌ | `$true` | Esclude siti di sistema (appcatalog, contentTypeHub, ecc.) |

> ⚠️* Obbligatorio specificare almeno uno tra `-Thumbprint` e `-CertificatePath`.

---

## Output CSV

Il file CSV contiene le seguenti colonne:

| Colonna | Descrizione |
|---|---|
| `SiteUrl` | URL della site collection |
| `SiteTitle` | Nome del sito |
| `ObjectType` | Tipo oggetto (`Site`, `List/Library`) |
| `ObjectUrl` | URL diretto all'oggetto |
| `ObjectTitle` | Nome dell'oggetto |
| `AnomalyType` | Codice anomalia (es. `UniquePermissions`, `ExternalUser`) |
| `AnomalyLabel` | Descrizione leggibile dell'anomalia |
| `Principal` | Utente o gruppo coinvolto |
| `Permission` | Livello di permesso (es. `Full Control`, `Edit`, `Read`) |
| `Detail` | Login name o dettaglio aggiuntivo |
| `ScannedAt` | Data e ora della scansione |

---

## Struttura Entra ID App Registration

L'App Registration deve avere:

| API | Permesso | Tipo |
|---|---|---|
| SharePoint | `Sites.FullControl.All` | Application |
| Microsoft Graph | `User.ReadWrite.All` | Application |

E in **Authentication**:
- Piattaforma: **Mobile and desktop applications**
- Redirect URI: `http://localhost`
- **Admin consent** concesso

---

## Note di sicurezza

- Il certificato `.pfx` contiene la chiave privata — conservalo in modo sicuro e non committarlo su repository
- Una volta importato nel Windows Certificate Store, il file `.pfx` può essere eliminato
- I permessi `Sites.FullControl.All` sono necessari per leggere i `RoleAssignments` su tutti i siti; considera di revocarli al termine delle scansioni periodiche se non necessari continuativamente
- Lo script è **read-only** — non modifica alcun permesso

---

## Troubleshooting

| Errore | Causa | Soluzione |
|---|---|---|
| `Unauthorized` | L'app non ha i permessi Application corretti | Verifica `Sites.FullControl.All` come Application permission con admin consent |
| `client_assertion or client_secret` | L'app è configurata come Web app invece che pubblica | Aggiungi la piattaforma Mobile/Desktop in Authentication |
| `No reply address is registered` | Manca il Redirect URI | Aggiungi `http://localhost` in Authentication → Mobile and desktop |
| `Specified method is not supported` | Versione vecchia del modulo PnP | Esegui `Update-Module PnP.PowerShell` |
| `Cannot find parameter` | Parametro non supportato dalla versione del modulo | Aggiorna il modulo SPO: `Update-Module Microsoft.Online.SharePoint.PowerShell` |
