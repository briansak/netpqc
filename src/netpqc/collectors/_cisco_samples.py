"""Sample Cisco IOS-XE command output, used by mock mode and unit tests.

The text mirrors the general layout of real devices. Exact wording varies
between releases, so the parsers are deliberately tolerant.
"""

SHOW_VERSION = """\
Cisco IOS XE Software, Version 17.03.04
Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2021 by Cisco Systems, Inc.

ROM: IOS-XE ROMMON

core-sw1 uptime is 2 weeks, 3 days, 4 hours, 12 minutes
System returned to ROM by Reload
System image file is "flash:packages.conf"

cisco C9300-48P (X86) processor with 1392702K/6147K bytes of memory.
Processor board ID FCW2146L0AB
"""

SHOW_IP_SSH = """\
SSH Enabled - version 2.0
Authentication methods:publickey,keyboard-interactive,password
Authentication Publickey Algorithms:x509v3-ssh-rsa,ssh-rsa
Hostkey Algorithms:x509v3-ssh-rsa,ssh-rsa
Encryption Algorithms:aes128-ctr,aes192-ctr,aes256-ctr
MAC Algorithms:hmac-sha2-256,hmac-sha2-512
KEX Algorithms:diffie-hellman-group14-sha1
Authentication timeout: 120 secs; Authentication retries: 3
Minimum expected Diffie Hellman key size : 2048 bits
IOS Keys in SECSH format(ssh-rsa, base64 encoded): TP-self-signed-1234567890
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDDpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWl
"""

# The key data is a DER SubjectPublicKeyInfo with a synthetic 2048-bit modulus.
SHOW_CRYPTO_KEY_MYPUBKEY_RSA = """\
% Key pair was generated at: 10:15:32 UTC Mar 1 2024
Key name: TP-self-signed-1234567890
Key type: RSA KEYS
 Storage Device: private-config
 Usage: General Purpose Key
 Key is not exportable. Redundancy enabled.
 Key Data:
  30820122 300D0609 2A864886 F70D0101 01050003 82010F00 3082010A 02820101
  00C3A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5 A5A5A5A5
  A5020301 0001
"""

SHOW_SOFTWARE_AUTHENTICITY = """\
SYSTEM IMAGE
------------
Image type              : Production
    Signer Information
        Common Name         : CiscoSystems
        Organization Unit   : C3900
        Organization Name   : CiscoSystems
        Certificate Serial Number : 0x5FCF4B3A
        Hash Algorithm      : SHA512
        Signature Algorithm : 2048-bit RSA
        Key Version         : A
"""

SHOW_CDP_NEIGHBORS_DETAIL = """\
-------------------------
Device ID: dist-sw2.example.net
Entry address(es):
  IP address: 192.0.2.250
Platform: cisco C9500-24Y4C,  Capabilities: Router Switch IGMP
Interface: TenGigabitEthernet1/1/1,  Port ID (outgoing port): TenGigabitEthernet1/0/1
Holdtime : 150 sec

Version :
Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)

advertisement version: 2
-------------------------
Device ID: ap-floor3
Entry address(es):
  IP address: 192.0.2.251
Platform: cisco AIR-AP2802I-B-K9,  Capabilities: Trans-Bridge
Interface: GigabitEthernet1/0/24,  Port ID (outgoing port): GigabitEthernet0
Holdtime : 120 sec

Version :
Cisco AP Software, ap3g3-k9w8 Version: 17.3.4.30

advertisement version: 2

Total cdp entries displayed : 2
"""

# Keyed by the exact command string the collector sends.
# Protocols read from configuration. Key and community values are synthetic; real
# devices show obfuscated ("7") hashes there, which the parsers never read.
SHOW_SNMP_USER = """\
User name: monitor
Engine ID: 800000090300001122334455
storage-type: nonvolatile        active
Authentication Protocol: SHA
Privacy Protocol: AES128
Group-name: v3priv

User name: legacy-ro
Engine ID: 800000090300001122334455
storage-type: nonvolatile        active
Authentication Protocol: MD5
Privacy Protocol: DES
Group-name: v3auth
"""

SHOW_SNMP_GROUP = """\
groupname: v3priv                           security model:v3 priv
contextname: <no context specified>         storage-type: nonvolatile
readview : v1default                        writeview: <no writeview specified>
notifyview: <no notifyview specified>
row status: active

groupname: v3auth                           security model:v3 auth
contextname: <no context specified>         storage-type: nonvolatile
readview : v1default                        writeview: <no writeview specified>
notifyview: <no notifyview specified>
row status: active
"""

SNMP_COMMUNITIES = """\
snmp-server community mock-community-1 RO
snmp-server community mock-community-2 RW 10
"""

RUNNING_BGP = """\
router bgp 65000
 bgp log-neighbor-changes
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 password 7 0822455D0A16
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 ao BGP-AO include-tcp-options accept-ao-mismatch-connections
 neighbor 192.0.2.3 remote-as 65003
 !
 address-family ipv4
  neighbor 192.0.2.1 activate
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.3 activate
 exit-address-family
"""

RUNNING_KEY_CHAINS = """\
key chain BGP-AO tcp
 key 1
  send-id 1
  recv-id 1
  key-string 7 0822455D0A16
  cryptographic-algorithm hmac-sha-256
key chain MKA-KEYS macsec
 key 01
  cryptographic-algorithm aes-256-cmac
  key-string 7 094F471A1A0A464058
  lifetime local 00:00:00 Jan 1 2026 infinite
"""

RUNNING_MACSEC = """\
key chain MKA-KEYS macsec
mka policy MKA-POLICY
 macsec-cipher-suite gcm-aes-256
interface TenGigabitEthernet1/1/1
 macsec network-link
 mka policy MKA-POLICY
 mka pre-shared-key key-chain MKA-KEYS
interface GigabitEthernet1/0/1
interface GigabitEthernet1/0/2
 macsec
"""

RUNNING_AAA = """\
radius server ISE-1
 address ipv4 10.0.0.5 auth-port 1812 acct-port 1813
 key 7 094F471A1A0A
radius server ISE-TLS
 address ipv4 10.0.0.6 auth-port 2083 acct-port 2083
 tls connectiontimeout 10
 tls trustpoint client TP-client
tacacs server TAC-1
 address ipv4 10.0.0.7
 key 7 094F471A1A0A
 single-connection
"""

MOCK_OUTPUTS: dict[str, str] = {
    "show version": SHOW_VERSION,
    "show ip ssh": SHOW_IP_SSH,
    "show crypto key mypubkey rsa": SHOW_CRYPTO_KEY_MYPUBKEY_RSA,
    "show software authenticity running": SHOW_SOFTWARE_AUTHENTICITY,
    "show cdp neighbors detail": SHOW_CDP_NEIGHBORS_DETAIL,
    "show snmp user": SHOW_SNMP_USER,
    "show snmp group": SHOW_SNMP_GROUP,
    "show running-config | include ^snmp-server community": SNMP_COMMUNITIES,
    "show running-config | section ^router bgp": RUNNING_BGP,
    "show running-config | section ^key chain": RUNNING_KEY_CHAINS,
    "show running-config | include ^interface|^mka policy|^ mka policy|macsec"
    "|mka pre-shared-key": RUNNING_MACSEC,
    "show running-config | section ^radius|^tacacs": RUNNING_AAA,
}
