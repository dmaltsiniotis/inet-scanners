# Internet Scanner Blocker

## Summary

This codebase serves as a repository for common "threat intelligence" gathering entities that scan the open internet. The goal is to build a comprehensive and centralized list of scanning entities.

You may choose to do with this information whatever you'd like. Originally, this list was used to implement firewall rules to block these background scanners, as they tend to pollute log files. To that end, there are a number of scripts in the `scripts` folder of varying formats that will read the `sources.json` file and create firewalls from them automatically.

### Currently supported scripts

* `unifi.ps1` - A PowerShell script that creates Traffic Matching Lists in a Ubiquiti firewall, and then maps those lists to a blocking v2 policy. See usage details below.
<!-- * `azure-nsg.ps1` - A PowerShell script that creates Azure Network Security Group entries for each source entity. - Work in progress -->
* [Your script here] - Feel free to submit a pull request implementing additional firewall implementations.

## Data

The `sources.json` file is a snapshot in time of all currently identified entities that gather such information. It is currently manually updated, but future versions of this codebase will provide a method of auto-updating. The difficulty with auto updating of course is that most of the entities only provide web-based documentation for block lists, and no programmatic access to the information required (although some do).

There are four methods to implement blocking:

* IPv4 firewall rules
* IPv6 firewall rules
* Reverse DNS
* AS-Path
* Http User-agent

Source entity JSON data structure:

```javascript
        {
            "name": "",                         // A concise alpha-numeric name, used as a prefix for downstream generated rules.
            "description": "",                  // Usually the companies tag-line, or some other additional information.
            "url": "",                          // The main website of the entity. Usually some brochure-ware site.
            "remarks": "",                      // Specific remarks about this entry that are noteable, such as if the entity does not provide opt-out instructions
            "opt-out-official-data": true,      // If the data in the ipv4/6, user-agent, and as lists are officially provided, or they had to be guessed.
            "opt-out-info": "",                 // Any specific opt-out URL provided by the entity.
            "out-out-api-enabled": false,       // Specified if the opt-out info easy to automate programmatically.
            "out-out-api-uri": "",              // If out-out-api-enabled is true, this field contains the programmatic URL that contains the IP lists.
            "user-agents": [],                  // Examples of the actual observed user-agent strings of these bots.
            "ipv4": [],                         // IPv4 CIDR blocks of the entities scanners to block, used to drive firewall rules.
            "ipv6": [],                         // IPv6 CIDR blocks of the entities scanners to block, used to drive firewall rules.
            "as": [],                           // Published AS paths of the scanners.
            "reverse-dns": [],                  // Published reverse DNS entries or format for the entities scanners.
            "last-updated": "1774656000000"     // The UNIX timestamp of when this data was last updated.
        }
```

## Scripts

There are a number of helper scripts located in the `scripts` folder to load the data from `sources.json` into the security tool of your choice. Currently the only script implemented is one targeting Unifi/Ubiquiti firewall policies via API key.

### UniFi Script Usage

Script location:

* `scripts/unfi.ps1`

What it does:

* Reads `sources.json`
* Builds normalized source lists (prefix: `netscan_`)
* Strips `/32` from IPv4 single*host entries
* Creates/updates UniFi Traffic Matching Lists
* Creates/updates UniFi blocking firewall policies (External -> Internal zones)

Parameters:

* `-ControllerUrl` (required): UniFi controller host or URL
* `-ApiKey` (required): UniFi API key
* `-SourcesPath` (optional): Path to source JSON. Default is `../sources.json` relative to script path
* `-IgnoreCertificateErrors` (optional): Ignore TLS certificate errors
* `-DryRun` (optional): Show planned actions without sending create/update requests

Example usage:

```powershell
.\scripts\unfi.ps1 -ControllerUrl <UDM_PRO_IP_ADDRESS> -ApiKey <YOUR_API_KEY> -IgnoreCertificateErrors
```

Dry run:

```powershell
.\scripts\unfi.ps1 -ControllerUrl <UDM_PRO_IP_ADDRESS> -ApiKey <YOUR_API_KEY> -IgnoreCertificateErrors -DryRun
```

## Appendix

Method for de-duplicating a list of IP address. For example, the OpenAI IPv4 lists for the three bots have overlapping CIDR blocks, which doesn't work with some firewall policies (such as Ubiquiti hardware).

```PowerShell
Get-Content .\list.txt |
ForEach-Object { $_.Trim() } |
Where-Object { $_ -ne '' } |
Sort-Object -Unique |
Set-Content .\list-sorted.txt
```
