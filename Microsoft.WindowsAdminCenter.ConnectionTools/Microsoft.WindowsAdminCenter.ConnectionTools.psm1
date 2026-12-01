#########################################################################################
#
# Copyright (c) Microsoft Corporation. All rights reserved.
#
# Connection Tools
#
#########################################################################################

Function CreateApplicationAccessToken {
    param(
        [PSCredential]$credentials,
        [string]$accessKey
    )

    if (($null -eq $credentials) -or [System.String]::IsNullOrEmpty($accessKey)) {
        return ""
    }

    $password = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto([System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($credentials.Password))
    $accessHashData = "$($accessKey):$($credentials.UserName):$($password)"
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $bytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($accessHashData))
    $sha256.Dispose()
    $accessToken = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{ accessHash = [System.Convert]::ToBase64String($bytes); username = $credentials.UserName; password = $password; })))
    return $accessToken
}

Function GetConnection {
    param(
        [Uri]
        $Endpoint,
        [System.Management.Automation.PSCredential]
        $Credentials,
        [string]
        $AccessKey
    )

    $params = @{
        Method          = "Get"
        useBasicParsing = $true
        userAgent       = "Scripts"
        uri             = [Uri]($Endpoint.ToString() + "api/connections")
    }

    # if there is no access token, it assumes it uses NTLM connection with Credentials or current user's context.
    $accessToken = CreateApplicationAccessToken -credentials $Credentials -accessKey $AccessKey
    if (-not [System.String]::IsNullOrEmpty($accessToken)) {
        $params.headers = @{ "application-access-token" = $accessToken; }
    }
    else {
        if ($Credentials) {
            $params.credential = $Credentials
        }
        else {
            $params.useDefaultCredentials = $true
        }
    }

    $response = Invoke-WebRequest @params
    if ($response.StatusCode -ne 200 ) {
        throw "Failed to get the connections"
    }

    $connections = ConvertFrom-Json $response.Content
    return $connections
}

Function RemoveConnection {
    param(
        [Uri]
        $Endpoint,
        [System.Management.Automation.PSCredential]
        $Credentials,
        [string]
        $ConnectionId,
        [string]
        $AccessKey
    )

    $params = @{
        Method          = "Delete"
        useBasicParsing = $true
        userAgent       = "Scripts"
        Uri             = [Uri]($endpoint.ToString() + "api/connections/" + $connectionId)
    }
    if ($Credential) {
        $params.credential = $Credential
    }
    else {
        $params.useDefaultCredentials = $True
    }

    $accessToken = CreateApplicationAccessToken -credentials $Credentials -accessKey $AccessKey
    if (-not [System.String]::IsNullOrEmpty($accessToken)) {
        $params.headers = @{ "application-access-token" = $accessToken; }
    }

    $response = Invoke-WebRequest @params
    if ($response.StatusCode -ge 300) {
        throw "Failed to remove the connection"
    }
}

Function ApplyConnection {
    param(
        [Uri]
        $Endpoint,
        [System.Management.Automation.PSCredential]
        $Credentials,
        [string]
        $Body,
        [string]
        $AccessKey
    )

    $accessToken = CreateApplicationAccessToken -credentials $Credentials -accessKey $AccessKey
    $parameters = @{
        Method      = "Put"
        useBasicParsing = $true
        Uri         = [Uri]($endpoint.ToString() + "api/connections")
        Body        = $Body
        ContentType = "application/json"
    }

    # if there is no access token, it assumes it uses NTLM connection with Credentials or current user's context.
    if (-not [System.String]::IsNullOrEmpty($accessToken)) {
        $parameters.headers = @{ "application-access-token" = $accessToken; }
    }
    elseif ($Credentials) {
        $parameters.credential = $Credentials
    }
    else {
        $parameters.useDefaultCredentials = $true
    }

    $response = Invoke-WebRequest @parameters
    if ($response.StatusCode -ge 300) {
        throw "Failed to remove the connection"
    }

    return $response
}

<#
.SYNOPSIS
Exports the connections available in the Windows Admin Center Gateway. Export them if a filename is provided.

.DESCRIPTION
Exports available connections to a file.

.PARAMETER Endpoint
The WAC endpoint URL.

.PARAMETER FileName
(Optional) File name to export the results. If not provided the result is shown in console.

.PARAMETER Credentials
(Optional) Credentials to authenticate with Windows Admin Center. If omitted, Windows Authentication uses the current user's context. Required with AccessKey if WAC uses form login.

.PARAMETER AccessKey
(Optional) The access key to the endpoint for form login. The access key can be created from the Advanced menu of Settings on Windows Admin Center UI. It isn't available or used with Windows Authentication.

.EXAMPLE
C:\PS> Export-WACConnection -Endpoint "https://localhost:6600" -FileName "wac-connections.csv"

.EXAMPLE
C:\PS> Export-WACConnection -Endpoint "https://localhost:6600" -FileName "wac-connections.csv" -AccessKey "<key string>" -Credentials (Get-Credential)

#>
Function Export-WACConnection {
    param(
        [Parameter(Mandatory = $true)]
        [Uri]
        $Endpoint,
        [Parameter(Mandatory = $false)]
        [string]
        $FileName,
        [Parameter(Mandatory = $false)]
        [PSCredential]
        $Credentials,
        [Parameter(Mandatory = $false)]
        [String]
        $AccessKey
    )

    $connections = GetConnection -Endpoint $Endpoint -Credentials $Credentials -AccessKey $AccessKey
    $connections = $connections.value | Select-Object -expand properties | Select-Object name, type, tags, groupId
    if ($PSBoundParameters.ContainsKey("FileName")) {
        $connections | Select-Object Name, Type, @{Name = "tags"; Expression = { $_.tags -join '|' } }, GroupId | Export-Csv -Path $FileName -NoTypeInformation
    }
    else {
        return $connections
    }
}

<#
.SYNOPSIS
Import the available connections in a file to the Windows Admin Center Gateway.

.DESCRIPTION
Imports all the connections specified into a file.

.PARAMETER Endpoint
The WAC endpoint URL.

.PARAMETER FileName
File name to import the connections from.

.PARAMETER Prune
(Optional) If present, the connections not included in the file will be removed from WAC.

.PARAMETER Credentials
(Optional) Credentials to authenticate with Windows Admin Center. If omitted, Windows Authentication uses the current user's context. Required with AccessKey if WAC uses form login.

.PARAMETER AccessKey
(Optional) The access key to the endpoint for form login. The access key can be created from the Advanced menu of Settings on Windows Admin Center UI. It isn't available or used with Windows Authentication.

.EXAMPLE
C:\PS> Import-WACConnection -Endpoint "https://localhost:6600" -FileName "wac-connections.csv"

.EXAMPLE
C:\PS> Import-WACConnection -Endpoint "https://localhost:6600" -FileName "wac-connections.csv" -AccessKey "<key string>" -Credentials (Get-Credential)

#>
Function Import-WACConnection {
    param(
        [Parameter(Mandatory = $true)]
        [Uri]
        $Endpoint,
        [Parameter(Mandatory = $false)]
        [System.Management.Automation.PSCredential]
        $Credentials,
        [Parameter(Mandatory = $true)]
        [string]
        $FileName,
        [Parameter(Mandatory = $false)]
        [switch]
        $Prune,
        [Parameter(Mandatory = $false)]
        [String]
        $AccessKey
    )

    $connectionsResult = GetConnection -Endpoint $Endpoint -Credentials $Credentials -AccessKey $AccessKey

    # Validate csv headers (order & case sensitive) required for connections to be imported
    $correctHeaders = @("name", "type", "tags", "groupId")
    $csvHeaders = (Get-Content $fileName -TotalCount 1).Split(",").Trim("`"' ")
    if (Compare-Object $correctHeaders $csvHeaders -SyncWindow 0 -CaseSensitive) {
        $correctHeadersFormatString = '"' + ($correctHeaders -join '","') + '"'
        throw "The CSV file does not have the correct headers. Correct header should be: $correctHeadersFormatString"
    }

    $connections = Import-Csv $fileName
    $connections | ForEach-Object {
        $connectionName = $_.name
        $id = ($_.type + "!" + $_.name)
        if ($_.groupId) {
            $id = ($id + "!" + $_.groupId)
        }
        $_ | Add-Member "id" $id

        # Get existing tags
        $existingTags = $connectionsResult.value | `
            where-Object { $_.properties.name -eq $connectionName } | `
            Select-Object @{Name = "Tags"; Expression = { $_.properties.tags } }
        [System.Array]$existingTags = $existingTags.Tags
        if ($_.tags) {
            # Get new tags
            [System.Array]$newTags = $_.tags.split("|")
        }
        else {
            # Reset variable to not use any stale tags from previous rows
            $newTags = $null
        }

        [System.Array]$tags = ($newTags + $existingTags) | Sort-Object -Unique | Where-Object { ![String]::IsNullOrWhiteSpace($_) }
        $_.tags = $tags
    }

    Try {
        $body = ConvertTo-Json @($connections)
        $response = ApplyConnection -Endpoint $Endpoint -Credentials $Credentials -AccessKey $AccessKey -Body $body
    }
    Catch {
        Try {
            $err = ConvertFrom-Json $_

            # TODO: Replace this with Test-Json cmdlet introduced in PowerShell 6.0+ after upgrade
            $validJson = $true
        }
        Catch {
            $validJson = $false
        }

        if ($validJson) {
            throw $err.error.message
        }
        else {
            throw $_
        }
    }

    if ($response) {
        if ($response.StatusCode -ne 200 ) {
            throw "Failed to import the connections"
        }
        $content = ConvertFrom-Json $response
        if ($content -and $content.errors) {
            Write-Host "The operation partially succeeded with errors:"
            Write-Warning ($content.errors | Format-List * | Out-String)
        }
        else {
            Write-Host "Import connections succeeded"
        }

        if ($prune) {
            $connectionsImported = $connections.id
            $connectionsRemove = $connectionsResult.value | Where-Object { $_.name -notin $connectionsImported }
            $connectionsRemove | ForEach-Object {
                RemoveConnection -Endpoint $Endpoint -ConnectionId $_.name -Credentials $Credentials -AccessKey $AccessKey
            }
        }
    }
}
