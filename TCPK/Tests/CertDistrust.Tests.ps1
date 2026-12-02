#requires -Version 5.1
# Pester 5: shipped certificates tied to the eMudhra CA key compromise (October 2026).
#
# Test-TcpkCertBundle hashes every certificate of a shipped file in-process (no openssl) and
# compares the cert SHA-256 and the SPKI SHA-256 with TCPK/Data/distrusted-ca.json. It used to
# read only the first certificate of a PEM bundle, dropped files of 256 KB or more without a
# trace (certifi's cacert.pem is about 290 KB), and reported an EC P-384 key as an RSA key
# below 2048 bits.
#
# Confidence follows what is measured. A compromised key in a trust bundle (two or more
# distinct CA certificates plus trust-store naming or a trust folder inside the scanned tree,
# or two or more roots and no leaf) is Confirmed. A single certificate, a chain, and any
# removed G3 root are leads. Roots inside a multi-certificate file leave the SHA-1 and expiry
# rules.
#
# The PEMs below are public CA certificates fetched from crt.sh by SHA-256: the 8 compromised
# intermediates, the 3 removed emSign G3 roots whose hashes TCPK recomputed, and AAA Certificate
# Services, which is deliberately not a match entry. They are not secrets. Test certificates
# that need a key are generated at run time with CertificateRequest (.NET Framework 4.7.2+).
#
# NB: -ForEach data lives at top-level (discovery) scope, not in BeforeAll.

$script:RecomputedNames = @(
    @{ Name = 'EM DV TLS CA - G3B' }
    @{ Name = 'EM DV TLS CA - G3C' }
    @{ Name = 'EM EV TLS CA - G3B' }
    @{ Name = 'EM EV TLS CA - G3C' }
    @{ Name = 'EM OV CS CA - G3B' }
    @{ Name = 'EM OV CS CA - G3C' }
    @{ Name = 'EM OV TLS CA - G3B' }
    @{ Name = 'EM OV TLS CA - G3C' }
    @{ Name = 'emSign Root TLS CA - G3' }
    @{ Name = 'emSign ECC Root CA - G3' }
    @{ Name = 'emSign Root CS CA - G3' }
)
$script:NoOpenssl = -not (Get-Command openssl -ErrorAction SilentlyContinue)
$script:NoCertRequest = -not ('System.Security.Cryptography.X509Certificates.CertificateRequest' -as [type])

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:ModuleRoot = Split-Path $psd1 -Parent
    $script:Data = Get-Content -LiteralPath (Join-Path (Join-Path $script:ModuleRoot 'Data') 'distrusted-ca.json') -Raw | ConvertFrom-Json

    $script:Dir = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-distrust-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null

    $script:Pem = @{
    'EM DV TLS CA - G3B' = @'
-----BEGIN CERTIFICATE-----
MIIDaDCCAu6gAwIBAgIQAKSu5njyM2K0wORgt3LyFDAKBggqhkjOPQQDAzBWMQsw
CQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl
ZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjUwNDMwMTU1
NDA4WhcNNDAwNDI4MTgzMDAwWjA/MQswCQYDVQQGEwJOTDETMBEGA1UECgwKZU11
ZGhyYSBCVjEbMBkGA1UEAwwSRU0gRFYgVExTIENBIC0gRzNCMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAE557ZwEqXc8RzXlERHahawr1eZKs3S4DhLLwgOOweTw47gS/J
hZ4eZ6+wTi+LyX90hbplqpEe6KTkW2LVzAPVa+Z4s8OMtNyTfKJGDiOEU8iSk10p
1E+R4VYGtjzO2rRoo4IBljCCAZIwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L
WUIgkFQwHQYDVR0OBBYEFOIeL+ccGTkOVUtiwSAkVzUkiiUUMB0GA1UdJQQWMBQG
CCsGAQUFBwMBBggrBgEFBQcDAjBdBgNVHSAEVjBUMDkGCysGAQQBg44hAQABMCow
KAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB
BAGDjiEBAmQwCAYGZ4EMAQIBMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY
aHR0cDovL29jc3AtYi5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw
b3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNRFZUTFNDQUczQi5wN2MwNwYDVR0f
BDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j
cmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E
AwMDaAAwZQIwLmsGXi6oFMJ2klkcEMXMug6gvxQWZWkewiDWVzQyl2L6z6DuQfPO
Ibh1grvdULDCAjEAxZvLlxUavG69J6wnSjC8XBbqNIQsJ6CE2QdNOe84Ptxb6VG8
gt2TlfJbHii+KNvK
-----END CERTIFICATE-----
'@
    'EM DV TLS CA - G3C' = @'
-----BEGIN CERTIFICATE-----
MIIDaDCCAu6gAwIBAgIPWIsuPCu4zaE+GhIJJUMhMAoGCCqGSM49BAMDMFYxCzAJ
BgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk
MSAwHgYDVQQDDBdlbVNpZ24gUm9vdCBUTFMgQ0EgLSBHMzAeFw0yNTA0MzAxNTM1
MDlaFw00MDA0MjgxODMwMDBaMEAxCzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtlTXVk
aHJhIEluYzEbMBkGA1UEAwwSRU0gRFYgVExTIENBIC0gRzNDMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAEOnp4YsjETTJN3WkDOmeCwO/u/kBV5ooSP6A3G6O9kZRRTuFy
pDPjYw8CvRiAN9nlFJ+bd9uUooHfmHsv6oiLdL3+j9pMEJnubKGVZv4+8OX2sJpV
bMyLpQVh3xsqRB0Bo4IBljCCAZIwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L
WUIgkFQwHQYDVR0OBBYEFK5+EFw8KZbBqEcnBVnx4D3U5QrzMB0GA1UdJQQWMBQG
CCsGAQUFBwMBBggrBgEFBQcDAjBdBgNVHSAEVjBUMDkGCysGAQQBg44hAQABMCow
KAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB
BAGDjiEBAmQwCAYGZ4EMAQIBMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY
aHR0cDovL29jc3AtYy5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw
b3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNRFZUTFNDQUczQy5wN2MwNwYDVR0f
BDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j
cmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E
AwMDaAAwZQIxAMEN2HWMocbuWdy1d33pH6JpMvP/V/DIS5PtZbv1Q7TXEbxrcyxg
yuddOJscYDJJlAIwB4sH1BpbScDzkdD4tJBSwrG/1Mx82vb8YaySehNuu1+1oXNd
AEKwaJ0mVzScy2+6
-----END CERTIFICATE-----
'@
    'EM EV TLS CA - G3B' = @'
-----BEGIN CERTIFICATE-----
MIIDaDCCAu2gAwIBAgIQAMfEHv6S2CXwXq6EGkqCwTAKBggqhkjOPQQDAzBWMQsw
CQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl
ZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjUwNDMwMTYw
MzMxWhcNNDAwNDI4MTgzMDAwWjA/MQswCQYDVQQGEwJOTDETMBEGA1UECgwKZU11
ZGhyYSBCVjEbMBkGA1UEAwwSRU0gRVYgVExTIENBIC0gRzNCMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAEJduoWmTTl9oLEFLp6lRuSHvv6pydnWigxerc/u91ppu11vwB
9Cv7ym60C81kwHZ+Nv/QXZeoE8WqDGyVMOec9fCGZGjxOAZCCqXIUYQLHiUlQOeQ
5LZUw4Uu1krx6GV9o4IBlTCCAZEwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L
WUIgkFQwHQYDVR0OBBYEFD7cINmJRpiHe4c/2IFHslwV2EcGMB0GA1UdJQQWMBQG
CCsGAQUFBwMBBggrBgEFBQcDAjBcBgNVHSAEVTBTMDkGCysGAQQBg44hAQABMCow
KAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB
BAGDjiEBAngwBwYFZ4EMAQEwdQYIKwYBBQUHAQEEaTBnMCQGCCsGAQUFBzABhhho
dHRwOi8vb2NzcC1iLmVtc2lnbi5jb20wPwYIKwYBBQUHMAKGM2h0dHA6Ly9yZXBv
c2l0b3J5LmVtc2lnbi5jb20vY2VydHMvRU1FVlRMU0NBRzNCLnA3YzA3BgNVHR8E
MDAuMCygKqAohiZodHRwOi8vY3JsLmVtc2lnbi5jb20vP3Jvb3R0bHNjYWczLmNy
bDAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAKBggqhkjOPQQD
AwNpADBmAjEA9Jq999oaOUKhFwopw33iCmt0OHIn3gjT43GfuOHR/YckXdwoNdDA
lIEhz0NgRO3/AjEAvY/a3OMvktIZLYjn+WLKmp0QhrIMV+e6EpS7j4GVeOKouNp6
MN/P+ByGeiRMghzB
-----END CERTIFICATE-----
'@
    'EM EV TLS CA - G3C' = @'
-----BEGIN CERTIFICATE-----
MIIDaDCCAu6gAwIBAgIQAIAJkopkEHYBrwX6LxnxCTAKBggqhkjOPQQDAzBWMQsw
CQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl
ZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjUwNDMwMTUz
OTMxWhcNNDAwNDI4MTgzMDAwWjBAMQswCQYDVQQGEwJVUzEUMBIGA1UECgwLZU11
ZGhyYSBJbmMxGzAZBgNVBAMMEkVNIEVWIFRMUyBDQSAtIEczQzB2MBAGByqGSM49
AgEGBSuBBAAiA2IABC1W6Cmm+4LGSkaX2WCvlR6QZ66R+SbTQwbaSKiq63hptqZ+
bSdCbgRCqgOzbhmI3/Y2UU7hzwf1uks/8qBmRa59MdWGatMao9JG6wsxd+6Zy3Vm
xRbOdICKZo+R8MR/yqOCAZUwggGRMB8GA1UdIwQYMBaAFOE6qyF88eNNVK7Ucrf9
i1lCIJBUMB0GA1UdDgQWBBSmJV6AqU2385Z8G8eR35K87kvrXzAdBgNVHSUEFjAU
BggrBgEFBQcDAQYIKwYBBQUHAwIwXAYDVR0gBFUwUzA5BgsrBgEEAYOOIQEAATAq
MCgGCCsGAQUFBwIBFhxodHRwOi8vcmVwb3NpdG9yeS5lbXNpZ24uY29tMA0GCysG
AQQBg44hAQJ4MAcGBWeBDAEBMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY
aHR0cDovL29jc3AtYy5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw
b3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNRVZUTFNDQUczQy5wN2MwNwYDVR0f
BDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j
cmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E
AwMDaAAwZQIwBy1wTnzH4lXDTy2PD91ysLjvnlVN3JbJmc1BIMEU8TOLkYVHibMc
9HeyonikFSfmAjEA6uE3QRxlrZTz/1/lXPTEMUhoauAtycagtlNFp79kjhvNa2/f
Aal1GNxsOutLnr0Y
-----END CERTIFICATE-----
'@
    'EM OV CS CA - G3B' = @'
-----BEGIN CERTIFICATE-----
MIIDWzCCAuCgAwIBAgIPeBiTP4+FtGGaKzX7qD0KMAoGCCqGSM49BAMDMFUxCzAJ
BgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk
MR8wHQYDVQQDDBZlbVNpZ24gUm9vdCBDUyBDQSAtIEczMB4XDTI1MDQzMDE2MDgy
N1oXDTQwMDQyODE4MzAwMFowPjELMAkGA1UEBhMCTkwxEzARBgNVBAoMCmVNdWRo
cmEgQlYxGjAYBgNVBAMMEUVNIE9WIENTIENBIC0gRzNCMHYwEAYHKoZIzj0CAQYF
K4EEACIDYgAEqrsPsGZqz88B+tUr/P1MK/LLPDSX3nOVDlgZth/mlQmHQcjEkUOb
NKBDHK/+W/m0wcjorgAB+fTcitgsWfNjnpbNbD1NsM7+wmw9YlF7N3YTcnQ/jord
d7EAZPKr5eBQo4IBizCCAYcwHwYDVR0jBBgwFoAUaHQD+IXKjVRQVx0W4MjeRQ2r
zS0wHQYDVR0OBBYEFHn66OzP2w11jaRY1p+27dx8Sd7mMBMGA1UdJQQMMAoGCCsG
AQUFBwMDMF4GA1UdIARXMFUwOQYLKwYBBAGDjiEBAAEwKjAoBggrBgEFBQcCARYc
aHR0cDovL3JlcG9zaXRvcnkuZW1zaWduLmNvbTAOBgwrBgEEAYOOIQECgUgwCAYG
Z4EMAQQBMHQGCCsGAQUFBwEBBGgwZjAkBggrBgEFBQcwAYYYaHR0cDovL29jc3At
Yi5lbXNpZ24uY29tMD4GCCsGAQUFBzAChjJodHRwOi8vcmVwb3NpdG9yeS5lbXNp
Z24uY29tL2NlcnRzL0VNT1ZDU0NBRzNCLnA3YzA2BgNVHR8ELzAtMCugKaAnhiVo
dHRwOi8vY3JsLmVtc2lnbi5jb20vP3Jvb3Rjc2NhZzMuY3JsMA4GA1UdDwEB/wQE
AwIBBjASBgNVHRMBAf8ECDAGAQH/AgEAMAoGCCqGSM49BAMDA2kAMGYCMQC/zr03
YEELsNKqzUtH2dVFi4BaKFdyrr/6G1dIWp8KAVgsw2/u4lyyboUDaC9jDvICMQC9
HTxku84tNX9dmHOtH7aC2Nu/JM0jTf6KjZAvovCJzzv1IFWSZpVLZibynMLXOrM=
-----END CERTIFICATE-----
'@
    'EM OV CS CA - G3C' = @'
-----BEGIN CERTIFICATE-----
MIIDWzCCAuGgAwIBAgIPVEt/kiwxriIKSpIpFvbmMAoGCCqGSM49BAMDMFUxCzAJ
BgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk
MR8wHQYDVQQDDBZlbVNpZ24gUm9vdCBDUyBDQSAtIEczMB4XDTI1MDQzMDE2Mzg0
MFoXDTQwMDQyODE4MzAwMFowPzELMAkGA1UEBhMCVVMxFDASBgNVBAoMC2VNdWRo
cmEgSW5jMRowGAYDVQQDDBFFTSBPViBDUyBDQSAtIEczQzB2MBAGByqGSM49AgEG
BSuBBAAiA2IABLnw4GNHAqacpqrdRDz9YsQbm6SyCSRpfXl052kaEm+5avs+NML9
O8X0gwYfJl3CpYQ2NHMjUQQ2so8E84YjYwZ5gOJQPgJTLWVGI1pxZaJZoe9Jb3Qb
X97neHII5Lj676OCAYswggGHMB8GA1UdIwQYMBaAFGh0A/iFyo1UUFcdFuDI3kUN
q80tMB0GA1UdDgQWBBTub3MpjW+/p7Mbw5U09hVWRHhmtzATBgNVHSUEDDAKBggr
BgEFBQcDAzBeBgNVHSAEVzBVMDkGCysGAQQBg44hAQABMCowKAYIKwYBBQUHAgEW
HGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDgYMKwYBBAGDjiEBAoFIMAgG
BmeBDAEEATB0BggrBgEFBQcBAQRoMGYwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3Nw
LWMuZW1zaWduLmNvbTA+BggrBgEFBQcwAoYyaHR0cDovL3JlcG9zaXRvcnkuZW1z
aWduLmNvbS9jZXJ0cy9FTU9WQ1NDQUczQy5wN2MwNgYDVR0fBC8wLTAroCmgJ4Yl
aHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290Y3NjYWczLmNybDAOBgNVHQ8BAf8E
BAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAKBggqhkjOPQQDAwNoADBlAjEA8yPg
8sntOhLwV2QXJ5LEaKSpo/fnE3uOgTadK73fDhyjiqr0Io9GVuQTYqBPbQ2TAjBg
euApmBS486+iei03lRrp139dPw6k28jjGNvWsAU7A1N86J1zPJVDEyVH+nMAWC0=
-----END CERTIFICATE-----
'@
    'EM OV TLS CA - G3B' = @'
-----BEGIN CERTIFICATE-----
MIIDZjCCAu2gAwIBAgIPbK2jZ/scEACIEg6iAtVoMAoGCCqGSM49BAMDMFYxCzAJ
BgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk
MSAwHgYDVQQDDBdlbVNpZ24gUm9vdCBUTFMgQ0EgLSBHMzAeFw0yNTA0MzAxNjAw
MTJaFw00MDA0MjgxODMwMDBaMD8xCzAJBgNVBAYTAk5MMRMwEQYDVQQKDAplTXVk
aHJhIEJWMRswGQYDVQQDDBJFTSBPViBUTFMgQ0EgLSBHM0IwdjAQBgcqhkjOPQIB
BgUrgQQAIgNiAARziXqg6zz9yosSQC/68KvE4SErr43ud4rJ7i1tuD+sKAxeBWOK
56Ks1xwyKo42HN659pxDArndjXPRzGyqsswK7k4hbOl53VGKSvS2JuVoTN1lgDft
DIVOTMEvTPhkbQ2jggGWMIIBkjAfBgNVHSMEGDAWgBThOqshfPHjTVSu1HK3/YtZ
QiCQVDAdBgNVHQ4EFgQUm9hlUa/n5yw3rQjuaRnZvzeErgowHQYDVR0lBBYwFAYI
KwYBBQUHAwEGCCsGAQUFBwMCMF0GA1UdIARWMFQwOQYLKwYBBAGDjiEBAAEwKjAo
BggrBgEFBQcCARYcaHR0cDovL3JlcG9zaXRvcnkuZW1zaWduLmNvbTANBgsrBgEE
AYOOIQECbjAIBgZngQwBAgIwdQYIKwYBBQUHAQEEaTBnMCQGCCsGAQUFBzABhhho
dHRwOi8vb2NzcC1iLmVtc2lnbi5jb20wPwYIKwYBBQUHMAKGM2h0dHA6Ly9yZXBv
c2l0b3J5LmVtc2lnbi5jb20vY2VydHMvRU1PVlRMU0NBRzNCLnA3YzA3BgNVHR8E
MDAuMCygKqAohiZodHRwOi8vY3JsLmVtc2lnbi5jb20vP3Jvb3R0bHNjYWczLmNy
bDAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAKBggqhkjOPQQD
AwNnADBkAjBAk+5BizdJhrED3wb7F2Gm7bWI60dlNd075nghT2TrR4NWKZtJZcbc
28xxIY/NONICMF6mPdsjosaqmvEMWqKcBh4vsIvXSKnQj5o8zrFB4oKS+accjYTe
8Dz3bQjauvy9uw==
-----END CERTIFICATE-----
'@
    'EM OV TLS CA - G3C' = @'
-----BEGIN CERTIFICATE-----
MIIDaDCCAu6gAwIBAgIPKWkmwiejoVJjkrGUgqUEMAoGCCqGSM49BAMDMFYxCzAJ
BgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk
MSAwHgYDVQQDDBdlbVNpZ24gUm9vdCBUTFMgQ0EgLSBHMzAeFw0yNTA0MzAxNTM3
NDFaFw00MDA0MjgxODMwMDBaMEAxCzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtlTXVk
aHJhIEluYzEbMBkGA1UEAwwSRU0gT1YgVExTIENBIC0gRzNDMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAEE4JRzVKskpjByKrZdzId65fnCb0LTKCspV3IrVHc/J0ViaFZ
fjpRIOHv1jHGPhg1ysrimGmmLhYx6KKBgatWYW3EXZGKvAnzqw5jz3kqpNztc4e+
N7ulaVSfHAKycO1no4IBljCCAZIwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L
WUIgkFQwHQYDVR0OBBYEFDTq6gzryQra+dDF4u2beMmHnhtsMB0GA1UdJQQWMBQG
CCsGAQUFBwMBBggrBgEFBQcDAjBdBgNVHSAEVjBUMDkGCysGAQQBg44hAQABMCow
KAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB
BAGDjiEBAm4wCAYGZ4EMAQICMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY
aHR0cDovL29jc3AtYy5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw
b3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNT1ZUTFNDQUczQy5wN2MwNwYDVR0f
BDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j
cmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E
AwMDaAAwZQIxAMSZt2xsPeumRdeSMSQ3CbzIZeQ/q7GDCWfeE1Pq+mhgA6gRM44c
NVF3xJ+wsxJk+wIwFJbaDMokD8Ei6eNOiA8yUMYvfzQyngmrhZQMdPCK1SewrR79
4rSb9vGqxZzelQth
-----END CERTIFICATE-----
'@
    'emSign Root TLS CA - G3' = @'
-----BEGIN CERTIFICATE-----
MIICKTCCAa+gAwIBAgIQDnYGcvFDRZ/I/gqwvAXjlDAKBggqhkjOPQQDAzBWMQsw
CQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl
ZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjQwMjA4MDgx
OTMyWhcNNDkwMjA3MDgxOTMyWjBWMQswCQYDVQQGEwJJTjElMCMGA1UECgwcZU11
ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRlZDEgMB4GA1UEAwwXZW1TaWduIFJvb3Qg
VExTIENBIC0gRzMwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAARfD9w/q1cWxL6D9bMG
H6CQ4u+gAV6GN9s+PwQx9Bl4hC+0iU8QOk8mWO/RwXQy10DCSxT8vSIJClHKp+Ao
4qJKdYeV0SwZ7LMQziyLfxIUOY6Grja/sQFwLKYf8EdDXAyjQjBAMB0GA1UdDgQW
BBThOqshfPHjTVSu1HK3/YtZQiCQVDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/
BAUwAwEB/zAKBggqhkjOPQQDAwNoADBlAjBhCFTkly7Yl7+s4hiw+k6ZJTXT2AiI
rvmsmfqPr5E7ecwXb6kXA5LTFd6rjwTuV3sCMQC9w6ZSbVq1mveMO6dKFziOzClT
KCT2RFT6yXtq6nzgRICgBmiXbJAXsmZ8yAwjyWc=
-----END CERTIFICATE-----
'@
    'emSign ECC Root CA - G3' = @'
-----BEGIN CERTIFICATE-----
MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG
EwJJTjETMBEGA1UECxMKZW1TaWduIFBLSTElMCMGA1UEChMcZU11ZGhyYSBUZWNo
bm9sb2dpZXMgTGltaXRlZDEgMB4GA1UEAxMXZW1TaWduIEVDQyBSb290IENBIC0g
RzMwHhcNMTgwMjE4MTgzMDAwWhcNNDMwMjE4MTgzMDAwWjBrMQswCQYDVQQGEwJJ
TjETMBEGA1UECxMKZW1TaWduIFBLSTElMCMGA1UEChMcZU11ZGhyYSBUZWNobm9s
b2dpZXMgTGltaXRlZDEgMB4GA1UEAxMXZW1TaWduIEVDQyBSb290IENBIC0gRzMw
djAQBgcqhkjOPQIBBgUrgQQAIgNiAAQjpQy4LRL1KPOxst3iAhKAnjlfSU2fySU0
WXTsuwYc58Byr+iuL+FBVIcUqEqy6HyC5ltqtdyzdc6LBtCGI79G1Y4PPwT01xyS
fvalY8L1X44uT6EYGQIrMgqCZH0Wk9GjQjBAMB0GA1UdDgQWBBR8XQKEE9TMipuB
zhccLikenEhjQjAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAKBggq
hkjOPQQDAwNpADBmAjEAvvNhzwIQHWSVB7gYboiFBS+DCBeQyh+KTOgNG3qxrdWB
CUfvO6wIBHxcmbHtRwfSAjEAnbpV/KlK6O3t5nYBQnvI+GDZjVGLVTv7jHvrZQnD
+JbNR6iC8hZVdyR+EhCVBCyj
-----END CERTIFICATE-----
'@
    'emSign Root CS CA - G3' = @'
-----BEGIN CERTIFICATE-----
MIICKDCCAa2gAwIBAgIQAY/OySfBFvWcmX7cDM0uKzAKBggqhkjOPQQDAzBVMQsw
CQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl
ZDEfMB0GA1UEAwwWZW1TaWduIFJvb3QgQ1MgQ0EgLSBHMzAeFw0yNDAyMDgwODMz
MTRaFw00OTAyMDcwODMzMTRaMFUxCzAJBgNVBAYTAklOMSUwIwYDVQQKDBxlTXVk
aHJhIFRlY2hub2xvZ2llcyBMaW1pdGVkMR8wHQYDVQQDDBZlbVNpZ24gUm9vdCBD
UyBDQSAtIEczMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAESl9kM5D0VA/Og76dz5Xz
w1hnGQ4fSR9993/qBkkvI48pXQVKOdyHCgAZThgWejQ8OpFRiTISjpabn4tfRFOY
uzhApR/XxGbkg9X+2cEtbyghF9CdoF91W22V/R2EVe4xo0IwQDAdBgNVHQ4EFgQU
aHQD+IXKjVRQVx0W4MjeRQ2rzS0wDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQF
MAMBAf8wCgYIKoZIzj0EAwMDaQAwZgIxAK9OlACrFod3UgWY1ai+DF9sGFhahU59
rv4jJyV01QaxGn0HErZ8gjHkngqe+tcFogIxAPTdW0hBmrGjhxBWdv9mZNdVFiJ4
lrZ3ahvimsLhTQpnDBgiGKv6Ov1Fx/CE6yjIAg==
-----END CERTIFICATE-----
'@
    'AAA Certificate Services' = @'
-----BEGIN CERTIFICATE-----
MIIEMjCCAxqgAwIBAgIBATANBgkqhkiG9w0BAQUFADB7MQswCQYDVQQGEwJHQjEb
MBkGA1UECAwSR3JlYXRlciBNYW5jaGVzdGVyMRAwDgYDVQQHDAdTYWxmb3JkMRow
GAYDVQQKDBFDb21vZG8gQ0EgTGltaXRlZDEhMB8GA1UEAwwYQUFBIENlcnRpZmlj
YXRlIFNlcnZpY2VzMB4XDTA0MDEwMTAwMDAwMFoXDTI4MTIzMTIzNTk1OVowezEL
MAkGA1UEBhMCR0IxGzAZBgNVBAgMEkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UE
BwwHU2FsZm9yZDEaMBgGA1UECgwRQ29tb2RvIENBIExpbWl0ZWQxITAfBgNVBAMM
GEFBQSBDZXJ0aWZpY2F0ZSBTZXJ2aWNlczCCASIwDQYJKoZIhvcNAQEBBQADggEP
ADCCAQoCggEBAL5AnfRu4ep2hxxNRUSOvkbIgwadwSr+GB+O5AL686tdUIoWMQua
BtDFcCLNSS1UY8y2bmhGC1Pqy0wkwLxyTurxFa70VJoSCsN6sjNg4tqJVfMiWPPe
3M/vg4aijJRPn2jymJBGhCfHdr/jzDUsi14HZGWCwEiwqJH5YZ92IFCokcdmtet4
YgNW8IoaE+oxox6gmf049vYnMlhvB/VruPsUK6+3qszWY19zjNoFmag4qMsXeDZR
rOme9Hg6jc8P2ULimAyrL58OAd7vn5lJ8S3frHRNG5i1R8XlKdH5kBjHYpy+g8cm
ez6KJcfA3Z3mNWgQIJ2P2N7Sw4ScDV7oL8kCAwEAAaOBwDCBvTAdBgNVHQ4EFgQU
oBEKIz6W8Qfs4q8p74Klf9AwpLQwDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQF
MAMBAf8wewYDVR0fBHQwcjA4oDagNIYyaHR0cDovL2NybC5jb21vZG9jYS5jb20v
QUFBQ2VydGlmaWNhdGVTZXJ2aWNlcy5jcmwwNqA0oDKGMGh0dHA6Ly9jcmwuY29t
b2RvLm5ldC9BQUFDZXJ0aWZpY2F0ZVNlcnZpY2VzLmNybDANBgkqhkiG9w0BAQUF
AAOCAQEACFb8AvCb6P+k+tZ7xkSAzk/ExfYAWMymtrwUSWgEdujm7l3sAg9g1o1Q
GE8mTgHj5rCl7r+8dFRBv/38ErjHT1r0iWAFf2C3BUrz9vHCv8S5dIa2LX1rzNLz
Rt0vxuBqw8M0Ayx9lt1awg6nCpnBBYurDC/zXDrPbDdVCYfeU0BsWO/8tqtlbgT2
G9w84FoVxp7Z8VlIMCFlA2zs6SFz7JsDoeA3raAVGI/6ugLOpyypEBMs1OUIJqsi
l2D4kF501KKaU73yqWjgom7C12yxow+ev+to51byrvLjKzg6CYG1a4XXvi3tPxq3
smPi9WIsgtRqAEFQ8TmDn5XpNpaYbg==
-----END CERTIFICATE-----
'@
    }

    # Writes the named PEMs (or literal PEM text) into $Rel under a fresh case folder and
    # returns the file path.
    function New-CertFile([string]$Rel, [string[]]$Parts, [string]$Padding = '') {
        $p = Join-Path $script:Dir $Rel
        New-Item -ItemType Directory -Path (Split-Path $p -Parent) -Force | Out-Null
        $body = @($Parts | ForEach-Object { if ($script:Pem.ContainsKey($_)) { $script:Pem[$_] } else { $_ } }) -join "`n"
        [IO.File]::WriteAllText($p, ($Padding + $body + "`n"), (New-Object Text.UTF8Encoding $false))
        return $p
    }

    function ConvertTo-TestPem([byte[]]$Der) {
        $b64 = [Convert]::ToBase64String($Der)
        $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
        "-----BEGIN CERTIFICATE-----`n" + ($lines -join "`n") + "`n-----END CERTIFICATE-----"
    }

    # A throwaway self-signed RSA certificate. -Ca sets basicConstraints cA=TRUE. -Expired
    # makes one whose notAfter was a year ago.
    function New-TestCertPem([int]$Bits, [string]$Cn, [switch]$Ca, [switch]$Expired) {
        $rsa = [System.Security.Cryptography.RSA]::Create($Bits)
        try {
            $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Cn", $rsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new([bool]$Ca, $false, 0, $true))
            $from = [DateTimeOffset]::UtcNow.AddDays(-1); $to = [DateTimeOffset]::UtcNow.AddYears(2)
            if ($Expired) { $from = [DateTimeOffset]::UtcNow.AddYears(-3); $to = [DateTimeOffset]::UtcNow.AddYears(-1) }
            $cert = $req.CreateSelfSigned($from, $to)
            return (ConvertTo-TestPem $cert.RawData)
        } finally { $rsa.Dispose() }
    }

    function Get-Rule($Findings, [string]$RuleId) { @($Findings | Where-Object { "$($_.RuleId)" -eq $RuleId }) }

    function Get-DistrustEntry([string]$Name) {
        @(@($script:Data.compromisedKeys) + @($script:Data.removedRoots) | Where-Object { $_.name -eq $Name })
    }

    # Makes $Dir unlistable for this account: a deny ListDirectory ACE on Windows, mode 000
    # elsewhere. Returns a scriptblock that undoes it, or $null (already undone) when the
    # folder can still be listed, as under root.
    function Lock-TestDir([string]$Dir) {
        $undo = $null
        try {
            if ($env:OS -eq 'Windows_NT') {
                $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'ListDirectory', 'None', 'None', 'Deny')
                $acl = Get-Acl -LiteralPath $Dir
                $acl.AddAccessRule($rule)
                Set-Acl -LiteralPath $Dir -AclObject $acl
                $undo = {
                    $a = Get-Acl -LiteralPath $Dir
                    $a.RemoveAccessRuleSpecific($rule)
                    Set-Acl -LiteralPath $Dir -AclObject $a
                }.GetNewClosure()
            } else {
                & chmod 000 $Dir 2>$null
                $undo = { & chmod 755 $Dir 2>$null }.GetNewClosure()
            }
        } catch {
            Write-Warning "could not lock $Dir : $($_.Exception.Message)"
        }
        if (-not $undo) { return $null }
        $listed = $true
        try { $null = Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop } catch { $listed = $false }
        if ($listed) { & $undo; return $null }
        return $undo
    }

    function Get-TestDer([string]$Name) {
        & (Get-Module TCPK) { param($t) (@(Split-TcpkPemCertificates -Text $t))[0].Der } $script:Pem[$Name]
    }

    # One DER element: tag, definite length, value.
    function New-DerTlv([int]$Tag, [byte[]]$Value) {
        $len = $Value.Length
        $hdr = if ($len -lt 0x80) { [byte[]]@($Tag, $len) }
               elseif ($len -lt 0x100) { [byte[]]@($Tag, 0x81, $len) }
               else { [byte[]]@($Tag, 0x82, ($len -shr 8), ($len -band 0xFF)) }
        return ,([byte[]]($hdr + $Value))
    }

    # A degenerate PKCS#7 SignedData holding the given certificates, as openssl crl2pkcs7
    # -nocrl writes it: ContentInfo { signedData, [0] { version 1, digestAlgorithms {},
    # encapContentInfo { data }, [0] certificates, signerInfos {} } }.
    function New-TestPkcs7([System.Collections.Generic.List[byte[]]]$Certs) {
        $oidSigned = [byte[]](0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02)
        $oidData   = [byte[]](0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01)
        $all = [byte[]]@()
        foreach ($c in $Certs) { $all = [byte[]]($all + $c) }
        $body = [byte[]]((New-DerTlv 0x02 ([byte[]](1))) + (New-DerTlv 0x31 ([byte[]]@())) + (New-DerTlv 0x30 $oidData) +
                         (New-DerTlv 0xA0 $all) + (New-DerTlv 0x31 ([byte[]]@())))
        $sd = New-DerTlv 0x30 $body
        return ,(New-DerTlv 0x30 ([byte[]]($oidSigned + (New-DerTlv 0xA0 $sd))))
    }

    function ConvertTo-ArmouredPem([byte[]]$Der, [string]$Armour) {
        $b64 = [Convert]::ToBase64String($Der)
        $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
        "-----BEGIN $Armour-----`n" + ($lines -join "`n") + "`n-----END $Armour-----"
    }

    # A certificate in OpenSSL trusted-certificate format: its DER followed by the trust
    # settings (X509_CERT_AUX) bytes.
    function ConvertTo-TrustedPem([byte[]]$Der, [byte[]]$Aux) {
        ConvertTo-ArmouredPem ([byte[]]($Der + $Aux)) 'TRUSTED CERTIFICATE'
    }

    # X509_CERT_AUX values, the bytes 'openssl x509 -addtrust / -addreject -trustout' writes.
    $script:AuxRejectAny   = [byte[]](0x30, 0x08, 0xA0, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x25, 0x00)
    $script:AuxTrustServer = [byte[]](0x30, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01)
    $script:AuxTrustEmail  = [byte[]](0x30, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04)
    $script:AuxTrustEmpty  = [byte[]](0x30, 0x02, 0x30, 0x00)

    # Stand-in for openssl, so the checks around it run on a host without it.
    function Set-OpensslDouble {
        Mock -ModuleName TCPK Get-Command { [pscustomobject]@{ Source = 'openssl-test-double' } } -ParameterFilter { "$Name" -eq 'openssl' }
        Mock -ModuleName TCPK Get-TcpkOpensslCertFacts {
            [pscustomobject]@{ Index = $Index; Subject = 'CN=tcpk-fixture'; Issuer = 'CN=tcpk-fixture-ca'; NotAfter = 'Jan  1 00:00:00 2099 GMT'
                SigAlg = 'ecdsa-with-SHA384'; KeyAlg = 'id-ecPublicKey'; KeyBits = 384; IsRsa = $false; IsDsa = $false }
        }
    }
}

AfterAll {
    if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) {
        Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'distrusted-ca.json content' {
    It 'lists the 8 intermediates, their 8 Sectigo cross-signs and the 6 removed G3 roots' {
        @($script:Data.compromisedKeys | Where-Object { $_.kind -eq 'intermediate' }).Count | Should -Be 8
        @($script:Data.compromisedKeys | Where-Object { $_.kind -eq 'cross-sign' }).Count | Should -Be 8
        @($script:Data.removedRoots).Count | Should -Be 6
        $script:Data.asOf | Should -Match '^\d{4}-\d{2}-\d{2}$'
        @($script:Data.sources).Count | Should -BeGreaterThan 3
    }

    It 'gives every entry a source URL, a date and a verified flag' {
        foreach ($e in @($script:Data.compromisedKeys) + @($script:Data.removedRoots)) {
            "$($e.source)" | Should -Match '^https://' -Because "$($e.name) needs a source"
            "$($e.date)" | Should -Match '^\d{4}-\d{2}-\d{2}$' -Because "$($e.name) needs a date"
            $e.verified | Should -BeOfType [bool]
            "$($e.certSha256)" | Should -Match '^[0-9a-f]{64}$'
        }
    }

    It 'lists real https URLs with a date as top-level sources' {
        foreach ($s in @($script:Data.sources)) {
            "$($s.url)" | Should -Match '^https://[^<>\s]+$'
            "$($s.date)" | Should -Match '^\d{4}-\d{2}-\d{2}$'
        }
    }

    It 'matches cross-signs by cert hash only and marks them not recomputed' {
        foreach ($e in @($script:Data.compromisedKeys | Where-Object { $_.kind -eq 'cross-sign' })) {
            $e.verified | Should -BeFalse
            (@($e.matchOn) -join ',') | Should -Be 'certSha256'
        }
    }

    It 'keeps AAA Certificate Services out of the match data' {
        foreach ($e in @($script:Data.compromisedKeys) + @($script:Data.removedRoots)) {
            "$($e.name)" | Should -Not -Match 'AAA Certificate Services'
        }
        $aaa = & (Get-Module TCPK) { param($p) Get-TcpkCertDerInfo -Der (@(Split-TcpkPemCertificates -Text $p))[0].Der } $script:Pem['AAA Certificate Services']
        $list = & (Get-Module TCPK) { Get-TcpkDistrustedCaList -Force }
        $list.ByCert.ContainsKey($aaa.CertSha256) | Should -BeFalse
        $list.BySpki.ContainsKey($aaa.SpkiSha256) | Should -BeFalse
    }

    It 'recomputes the cert and SPKI SHA-256 of <Name> to the recorded values' -ForEach $script:RecomputedNames {
        $entry = @(Get-DistrustEntry $Name)
        $entry.Count | Should -Be 1
        $info = & (Get-Module TCPK) { param($p) Get-TcpkCertDerInfo -Der (@(Split-TcpkPemCertificates -Text $p))[0].Der } $script:Pem[$Name]
        $info.CertSha256 | Should -Be $entry[0].certSha256
        $info.SpkiSha256 | Should -Be $entry[0].spkiSha256
        if ($entry[0].serial) { $info.Serial | Should -Be $entry[0].serial }
        $info.Subject | Should -Match ([regex]::Escape("CN=$Name"))
        $info.IsCa | Should -BeTrue
        $entry[0].verified | Should -BeTrue
    }
}

Describe 'distrusted-CA lookup' {
    It 'turns a cross-sign that matches on cert hash and on the original SPKI into one hit' {
        $x = @($script:Data.compromisedKeys | Where-Object { $_.kind -eq 'cross-sign' -and $_.sameKeyAs -eq 'EM EV TLS CA - G3B' })[0]
        $orig = @(Get-DistrustEntry 'EM EV TLS CA - G3B')[0]
        $info = [pscustomobject]@{ CertSha256 = $x.certSha256; SpkiSha256 = $orig.spkiSha256 }
        $hits = @(& (Get-Module TCPK) { param($i) Find-TcpkDistrustedCaMatch -Info $i -List (Get-TcpkDistrustedCaList) } $info)
        $hits.Count | Should -Be 1
        $hits[0].Kind | Should -Be 'compromised-key'
        $hits[0].Entry.name | Should -Be $x.name
        $hits[0].Matches.Count | Should -Be 2
        $text = & (Get-Module TCPK) { param($h) Format-TcpkDistrustMatches -Hit $h } $hits[0]
        $text | Should -Match "spkiSha256=$($orig.spkiSha256) -> ListEntry='EM EV TLS CA - G3B'"
        $text | Should -Match 'verified=False'
    }

    It 'finds nothing for hashes that are not on the list' {
        $info = [pscustomobject]@{ CertSha256 = ('0' * 64); SpkiSha256 = ('f' * 64) }
        @(& (Get-Module TCPK) { param($i) Find-TcpkDistrustedCaMatch -Info $i -List (Get-TcpkDistrustedCaList) } $info).Count | Should -Be 0
    }
}

Describe 'DER reader' {
    It 'reads short and long-form lengths' {
        $r = & (Get-Module TCPK) {
            $b = New-Object byte[] 131
            $b[0] = 0x04; $b[1] = 0x81; $b[2] = 0x80
            $one = Read-TcpkDerTlv -Bytes $b -Offset 0
            $c = New-Object byte[] 304
            $c[0] = 0x30; $c[1] = 0x82; $c[2] = 0x01; $c[3] = 0x2C
            $two = Read-TcpkDerTlv -Bytes $c -Offset 0
            $d = [byte[]](0x02, 0x01, 0x05)
            $short = Read-TcpkDerTlv -Bytes $d -Offset 0
            @($one, $two, $short)
        }
        $r[0].Length | Should -Be 128; $r[0].ValueOffset | Should -Be 3; $r[0].End | Should -Be 131
        $r[1].Length | Should -Be 300; $r[1].ValueOffset | Should -Be 4; $r[1].End | Should -Be 304
        $r[2].Length | Should -Be 1; $r[2].ValueOffset | Should -Be 2
    }

    It 'rejects a truncated value, an indefinite length and a non-certificate' {
        # The messages are pinned so a missing function (CommandNotFound) cannot pass this.
        { & (Get-Module TCPK) { Read-TcpkDerTlv -Bytes ([byte[]](0x30, 0x82, 0x01, 0x00, 0x00)) -Offset 0 } } |
            Should -Throw -ExpectedMessage 'DER: element at offset 0 runs past its container (260 > 5)'
        { & (Get-Module TCPK) { Read-TcpkDerTlv -Bytes ([byte[]](0x30, 0x81)) -Offset 0 } } |
            Should -Throw -ExpectedMessage 'DER: truncated length at offset 0'
        { & (Get-Module TCPK) { Read-TcpkDerTlv -Bytes ([byte[]](0x30, 0x80, 0x00, 0x00)) -Offset 0 } } |
            Should -Throw -ExpectedMessage 'DER: indefinite length at offset 0 is not DER'
        { & (Get-Module TCPK) { Get-TcpkCertDerInfo -Der ([byte[]](0x30, 0x03, 0x02, 0x01, 0x01)) } } |
            Should -Throw -ExpectedMessage 'DER: not an X.509 certificate*'
    }

    It 'splits a bundle into every certificate in file order' {
        $text = "# comment`n" + $script:Pem['AAA Certificate Services'] + "`n# another`n" + $script:Pem['EM DV TLS CA - G3B'] + "`n"
        $blocks = & (Get-Module TCPK) { param($t) @(Split-TcpkPemCertificates -Text $t) } $text
        $blocks.Count | Should -Be 2
        $blocks[1].Index | Should -Be 2
        $blocks[1].Der.Length | Should -BeGreaterThan 500
    }
}

Describe 'Test-TcpkCertBundle distrusted CA rules' {
    It 'reports a compromised intermediate that is not the first entry of a trust bundle as HIGH Confirmed' {
        $p = New-CertFile 'bundle-a/LabApp/resources/cacert.pem' @('AAA Certificate Services', 'emSign ECC Root CA - G3', 'EM DV TLS CA - G3B')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path (Split-Path $p -Parent)) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'HIGH'
        $hits[0].Confidence | Should -Be 'Confirmed'
        $hits[0].Cwe | Should -Contain 'CWE-295'
        $hits[0].Title | Should -Match 'EM DV TLS CA - G3B'
        $hits[0].Title | Should -Match 'eMudhra'
        $hits[0].File | Should -Be $p
        $ev = "$($hits[0].Evidence)"
        $ev | Should -Match ([regex]::Escape($p))
        $ev | Should -Match 'Certificate=#3 of 3'
        $ev | Should -Match 'CN=EM DV TLS CA - G3B'
        $ev | Should -Match 'certSha256=42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493'
        $ev | Should -Match 'spkiSha256=ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105'
        $ev | Should -Match "ListEntry='EM DV TLS CA - G3B'"
        "$($hits[0].Fix)" | Should -Match 'certifi'
    }

    It 'reports the same certificate alone as MEDIUM Inferred' {
        $p = New-CertFile 'single-a/LabApp/resources/em-dv-tls.pem' @('EM DV TLS CA - G3B')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
        $hits[0].Confidence | Should -Be 'Inferred'
        "$($hits[0].Evidence)" | Should -Match 'Certificate=#1 of 1'
    }

    It 'reads a DER-encoded .cer file' {
        $der = & (Get-Module TCPK) { param($t) (@(Split-TcpkPemCertificates -Text $t))[0].Der } $script:Pem['EM OV CS CA - G3C']
        $p = Join-Path $script:Dir 'der-a/LabApp/signing.cer'
        New-Item -ItemType Directory -Path (Split-Path $p -Parent) -Force | Out-Null
        [IO.File]::WriteAllBytes($p, $der)
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Title | Should -Match 'EM OV CS CA - G3C'
        $hits[0].Confidence | Should -Be 'Inferred'
    }

    # The diagnosis: a removed G3 root in a bundle is a lead (the root key is not compromised
    # and distrust differs per root program), so it is never Confirmed.
    It 'reports a removed G3 root in a trust bundle as a MEDIUM lead with the Microsoft removal date' {
        $p = New-CertFile 'bundle-b/LabApp/trusted/ca-bundle.crt' @('AAA Certificate Services', 'emSign Root CS CA - G3')
        $f = @(Test-TcpkCertBundle -Path $p)
        @(Get-Rule $f 'cert.compromised-ca-key').Count | Should -Be 0
        $hits = @(Get-Rule $f 'cert.removed-root-ca')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
        $hits[0].Confidence | Should -Be 'Inferred'
        "$($hits[0].Evidence)" | Should -Match "Bundle=yes, by file name 'ca-bundle.crt'"
        $hits[0].Title | Should -Match 'emSign Root CS CA - G3'
        "$($hits[0].Description)" | Should -Match 'Microsoft removed it from the Windows trusted root list on 2026-10-26'
        "$($hits[0].Description)" | Should -Match 'revocation'
        "$($hits[0].Evidence)" | Should -Match 'Certificate=#2 of 2'
        "$($hits[0].Evidence)" | Should -Match 'certSha256=f2edaaff3d9b701fb4d14c9f285f8c0bad90fc3bcc1fa07d47f4718edaba34a5'
    }

    It 'treats two self-issued roots with no leaf as a trust bundle even without a telling name' {
        $p = New-CertFile 'bundle-c/LabApp/resources/extra.pem' @('AAA Certificate Services', 'emSign Root TLS CA - G3')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.removed-root-ca')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
        "$($hits[0].Evidence)" | Should -Match 'content \(2 self-issued roots among 2 CA certificates'
    }

    It 'reports a removed root shipped on its own as LOW Inferred' {
        $p = New-CertFile 'single-b/LabApp/resources/emsign-tls-g3.pem' @('emSign Root TLS CA - G3')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.removed-root-ca')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'LOW'
        $hits[0].Confidence | Should -Be 'Inferred'
    }

    It 'does not treat a leaf plus its chain as a trust bundle' -Skip:$script:NoCertRequest {
        $leaf = New-TestCertPem -Bits 2048 -Cn 'tcpk-fixture-leaf'
        $p = New-CertFile 'chain-a/LabApp/resources/server-chain.pem' @($leaf, 'EM DV TLS CA - G3B', 'emSign Root TLS CA - G3')
        $f = @(Test-TcpkCertBundle -Path $p)
        $hits = @(Get-Rule $f 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Confidence | Should -Be 'Inferred'
        @(Get-Rule $f 'cert.removed-root-ca')[0].Severity | Should -Be 'LOW'
    }

    It 'raises nothing for an unrelated bundle, AAA Certificate Services included' -Skip:$script:NoCertRequest {
        $ca = New-TestCertPem -Bits 2048 -Cn 'tcpk-fixture-ca' -Ca
        $p = New-CertFile 'bundle-d/LabApp/resources/cacert.pem' @('AAA Certificate Services', $ca)
        $f = @(Test-TcpkCertBundle -Path $p)
        @(Get-Rule $f 'cert.compromised-ca-key').Count | Should -Be 0
        @(Get-Rule $f 'cert.removed-root-ca').Count | Should -Be 0
    }

    It 'evaluates a bundle above the old 256 KB cap' {
        $pad = ("# filler line for a large trust bundle, not part of any certificate`n" * 4600)
        $p = New-CertFile 'big-a/LabApp/resources/cacert.pem' @('AAA Certificate Services', 'EM EV TLS CA - G3C') -Padding $pad
        (Get-Item -LiteralPath $p).Length | Should -BeGreaterThan 262144
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Title | Should -Match 'EM EV TLS CA - G3C'
        $hits[0].Severity | Should -Be 'HIGH'
    }

    It 'records a size-cap scan gap for a file above the cap instead of dropping it silently' {
        $p = New-CertFile 'big-b/LabApp/resources/cacert.pem' @('EM EV TLS CA - G3C')
        $old = & (Get-Module TCPK) { $script:TcpkCertFileMaxBytes }
        try {
            & (Get-Module TCPK) { $script:TcpkCertFileMaxBytes = 512; Reset-TcpkScanStats }
            $f = @(Test-TcpkCertBundle -Path (Split-Path $p -Parent))
            @(Get-Rule $f 'cert.compromised-ca-key').Count | Should -Be 0
            $stats = & (Get-Module TCPK) { Get-TcpkScanStats }
            # A size cap is not an unreadable directory (ACL), so it is not counted as one.
            [int]$stats.ViewCappedCount | Should -Be 1
            [int]$stats.UnreadableCount | Should -Be 0
            (@($stats.ViewCappedSample) -join "`n") | Should -Match ([regex]::Escape($p))
            (@($stats.ViewCappedSample) -join "`n") | Should -Match 'cert file cap'
        } finally {
            & (Get-Module TCPK) { param($v) $script:TcpkCertFileMaxBytes = $v; Reset-TcpkScanStats } $old
        }
    }
}

Describe 'Test-TcpkCertBundle trust bundle classification' {
    # One certificate never counts as a bundle: a file name says nothing measured about how
    # the app uses it.
    It 'keeps a single certificate named <Name> a MEDIUM lead' -ForEach @(
        @{ Name = 'ca-cert.pem' }, @{ Name = 'rootCA.pem' }, @{ Name = 'cacert.pem' }, @{ Name = 'truststore.pem' }
    ) {
        $p = New-CertFile "name-$Name/LabApp/res/$Name" @('EM DV TLS CA - G3B')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
        $hits[0].Confidence | Should -Be 'Inferred'
        "$($hits[0].Evidence)" | Should -Match 'Bundle=no'
    }

    It 'keeps a single certificate in a trusted folder a lead' {
        $null = New-CertFile 'folder-a/LabApp/trusted/em.pem' @('EM DV TLS CA - G3B')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path (Join-Path $script:Dir 'folder-a/LabApp')) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Confidence | Should -Be 'Inferred'
    }

    It 'counts a trust folder inside the scanned tree but not one above the scan root' {
        # One root plus one intermediate in a plain-named file: only the folder can make it a bundle.
        $null = New-CertFile 'folder-b/LabApp/trusted/extra.pem' @('AAA Certificate Services', 'EM DV TLS CA - G3B')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path (Join-Path $script:Dir 'folder-b/LabApp')) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'HIGH'
        $hits[0].Confidence | Should -Be 'Confirmed'
        "$($hits[0].Evidence)" | Should -Match "folder 'trusted' inside the scanned tree"

        $null = New-CertFile 'folder-c/trust/LabApp/res/extra.pem' @('AAA Certificate Services', 'EM DV TLS CA - G3B')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path (Join-Path $script:Dir 'folder-c/trust/LabApp')) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
        $hits[0].Confidence | Should -Be 'Inferred'
    }

    It 'treats an intermediate with its own root as a chain file, not a trust bundle' {
        $p = New-CertFile 'chain-b/LabApp/res/chain.pem' @('EM DV TLS CA - G3B', 'emSign Root TLS CA - G3')
        $f = @(Test-TcpkCertBundle -Path $p)
        $k = @(Get-Rule $f 'cert.compromised-ca-key')
        $k.Count | Should -Be 1
        $k[0].Severity | Should -Be 'MEDIUM'
        $k[0].Confidence | Should -Be 'Inferred'
        $r = @(Get-Rule $f 'cert.removed-root-ca')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'LOW'
    }

    # OpenSSL loads every certificate of a CA file as trusted, and an internal server
    # certificate appended to certifi's cacert.pem is common, so a leaf does not cancel
    # trust-store naming. Without the name or folder a leaf still makes it a chain file.
    It 'keeps trust-store naming when an end-entity certificate is appended' -Skip:$script:NoCertRequest {
        $leaf = New-TestCertPem -Bits 2048 -Cn 'tcpk-fixture-appended-leaf'
        $p = New-CertFile 'leaf-a/LabApp/resources/cacert.pem' @('AAA Certificate Services', 'emSign ECC Root CA - G3', 'EM DV TLS CA - G3B', $leaf)
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'HIGH'
        $hits[0].Confidence | Should -Be 'Confirmed'
        "$($hits[0].Evidence)" | Should -Match "file name 'cacert.pem', 3 CA certificates and 1 end-entity certificate"

        $p = New-CertFile 'leaf-b/LabApp/resources/extra.pem' @('AAA Certificate Services', 'emSign ECC Root CA - G3', 'EM DV TLS CA - G3B', $leaf)
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
        $hits[0].Confidence | Should -Be 'Inferred'
    }

    It 'reports a certificate that appears twice in one bundle once, naming both places' {
        $p = New-CertFile 'dup-a/LabApp/res/cacert.pem' @('AAA Certificate Services', 'EM DV TLS CA - G3B', 'EM DV TLS CA - G3B')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'HIGH'
        $hits[0].Confidence | Should -Be 'Confirmed'
        $ev = "$($hits[0].Evidence)"
        $ev | Should -Match 'Certificate=#2 of 3'
        $ev | Should -Match 'SameCertificateAlsoAt=#3'
        $ev | Should -Match "file name 'cacert.pem', 2 CA certificates"
    }
}

Describe 'Test-TcpkCertBundle parse gaps' {
    It 'lists empty and truncated certificate blocks in one cert.parse-skipped finding, not as an unreadable directory' {
        $d = Join-Path $script:Dir 'gaps-a/LabApp/res'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        # A SEQUENCE header that claims 290 bytes and carries 2.
        $short = [Convert]::ToBase64String([byte[]](0x30, 0x82, 0x01, 0x22, 0x30, 0x0d))
        [IO.File]::WriteAllText((Join-Path $d 'empty.pem'), "-----BEGIN CERTIFICATE-----`n-----END CERTIFICATE-----`n")
        [IO.File]::WriteAllText((Join-Path $d 'trunc.pem'), "-----BEGIN CERTIFICATE-----`n$short`n-----END CERTIFICATE-----`n")
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        try {
            $f = @(Test-TcpkCertBundle -Path $d)
            $gap = @(Get-Rule $f 'cert.parse-skipped' | Where-Object { "$($_.Title)" -match 'could not be fully parsed' })
            $gap.Count | Should -Be 1
            $gap[0].Severity | Should -Be 'INFO'
            $gap[0].Confidence | Should -Be 'Skipped'
            $gap[0].Title | Should -Match '^2 certificate'
            "$($gap[0].Evidence)" | Should -Match 'empty\.pem certificate #1: empty certificate block'
            "$($gap[0].Evidence)" | Should -Match 'trunc\.pem certificate #1: DER:'
            [int](& (Get-Module TCPK) { Get-TcpkScanStats }).UnreadableCount | Should -Be 0
        } finally {
            & (Get-Module TCPK) { Reset-TcpkScanStats }
        }
    }

    It 'reads TRUSTED CERTIFICATE and X509 CERTIFICATE blocks and hashes the certificate without its trust settings' {
        $der = & (Get-Module TCPK) { param($t) (@(Split-TcpkPemCertificates -Text $t))[0].Der } $script:Pem['EM DV TLS CA - G3B']
        # OpenSSL trusted-certificate format: the certificate followed by its trust settings,
        # SEQUENCE { SEQUENCE { OID serverAuth } }, as 'openssl x509 -addtrust serverAuth -trustout' writes it.
        $aux = [byte[]](0x30, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01)
        $trusted = (ConvertTo-TestPem ([byte[]]($der + $aux))) -replace 'CERTIFICATE-----', 'TRUSTED CERTIFICATE-----'
        $blocks = & (Get-Module TCPK) { param($t) @(Split-TcpkPemCertificates -Text $t) } ($script:Pem['AAA Certificate Services'] + "`n" + $trusted)
        $blocks.Count | Should -Be 2
        $blocks[1].Armour | Should -Be 'TRUSTED CERTIFICATE'

        $p = New-CertFile 'armour-a/LabApp/res/cacert.pem' @('AAA Certificate Services', $trusted)
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'HIGH'
        $hits[0].Confidence | Should -Be 'Confirmed'
        $ev = "$($hits[0].Evidence)"
        $ev | Should -Match 'Certificate=#2 of 2'
        $ev | Should -Match 'certSha256=42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493'

        $old = (ConvertTo-TestPem $der) -replace 'CERTIFICATE-----', 'X509 CERTIFICATE-----'
        $p = New-CertFile 'armour-b/LabApp/res/em.pem' @($old)
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $hits.Count | Should -Be 1
        $hits[0].Confidence | Should -Be 'Inferred'
    }

    It 'leaves out a raw DER file that is not a certificate instead of listing it as broken' {
        # The SubjectPublicKeyInfo of a real certificate, and a PKCS#8-shaped SEQUENCE
        # { INTEGER 0, SEQUENCE {}, OCTET STRING }.
        $spki = & (Get-Module TCPK) { param($t)
            $der = (@(Split-TcpkPemCertificates -Text $t))[0].Der
            $top = Get-TcpkDerChildren -Bytes $der -Tlv (Read-TcpkDerTlv -Bytes $der -Offset 0)
            $s = (Get-TcpkDerChildren -Bytes $der -Tlv $top[0])[6]
            Get-TcpkDerSlice -Bytes $der -Offset $s.Offset -Count ($s.End - $s.Offset)
        } $script:Pem['AAA Certificate Services']
        $spki[0] | Should -Be 0x30
        $d = Join-Path $script:Dir 'rawder-a/LabApp/res'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $d 'pub.der'), [byte[]]$spki)
        [IO.File]::WriteAllBytes((Join-Path $d 'pub.cer'), [byte[]]$spki)
        [IO.File]::WriteAllBytes((Join-Path $d 'key.der'), [byte[]](0x30, 0x08, 0x02, 0x01, 0x00, 0x30, 0x00, 0x04, 0x01, 0x00))
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        try {
            $f = @(Test-TcpkCertBundle -Path $d | Where-Object { "$($_.Title)" -notmatch 'openssl not on PATH' })
            $f.Count | Should -Be 0
            [int](& (Get-Module TCPK) { Get-TcpkScanStats }).UnreadableCount | Should -Be 0
        } finally {
            & (Get-Module TCPK) { Reset-TcpkScanStats }
        }
    }

    It 'records a folder it cannot list as an unreadable scan gap and still scans the rest' {
        $root = Join-Path $script:Dir 'locked-a/LabApp'
        $null = New-CertFile 'locked-a/LabApp/ok/emsign-tls-g3.pem' @('emSign Root TLS CA - G3')
        $null = New-CertFile 'locked-a/LabApp/locked/cacert.pem' @('AAA Certificate Services', 'EM DV TLS CA - G3B')
        $locked = (Get-Item -LiteralPath (Join-Path $root 'locked')).FullName
        $undo = Lock-TestDir $locked
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        try {
            if (-not $undo) {
                Set-ItResult -Skipped -Because 'this account can list a folder after it is locked (running as root?)'
                return
            }
            $f = @(Test-TcpkCertBundle -Path $root)
            @(Get-Rule $f 'cert.removed-root-ca').Count | Should -Be 1
            @(Get-Rule $f 'cert.compromised-ca-key').Count | Should -Be 0
            $stats = & (Get-Module TCPK) { Get-TcpkScanStats }
            [int]$stats.UnreadableCount | Should -Be 1
            (@($stats.UnreadableSample) -join "`n") | Should -Match ([regex]::Escape($locked))
        } finally {
            if ($undo) { & $undo }
            & (Get-Module TCPK) { Reset-TcpkScanStats }
        }
    }

    It 'lists a certificate whose expiry date openssl printed but TCPK cannot parse' {
        $p = New-CertFile 'date-a/LabApp/res/pinned.pem' @('emSign ECC Root CA - G3')
        # Stand-ins for openssl, so this runs on a host without it.
        Mock -ModuleName TCPK Get-Command { [pscustomobject]@{ Source = 'openssl-test-double' } } -ParameterFilter { "$Name" -eq 'openssl' }
        Mock -ModuleName TCPK Get-TcpkOpensslCertFacts {
            [pscustomobject]@{ Index = $Index; Subject = 'CN=tcpk-fixture'; Issuer = 'CN=tcpk-fixture'; NotAfter = 'not a date'
                SigAlg = 'ecdsa-with-SHA384'; KeyAlg = 'id-ecPublicKey'; KeyBits = 384; IsRsa = $false; IsDsa = $false }
        }
        $f = @(Test-TcpkCertBundle -Path $p)
        Should -Invoke -ModuleName TCPK Get-TcpkOpensslCertFacts -Times 1 -Exactly
        @(Get-Rule $f 'cert.expired').Count | Should -Be 0
        @(Get-Rule $f 'cert.expiring-soon').Count | Should -Be 0
        $gap = @(Get-Rule $f 'cert.parse-skipped' | Where-Object { "$($_.Title)" -match 'could not be fully parsed' })
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match '^1 certificate'
        "$($gap[0].Evidence)" | Should -Match "pinned\.pem certificate #1: notAfter 'not a date' not parsable, expiry not checked"
    }

    It 'reports a distrusted-CA list that fails to load as a skipped check, not as an unreadable directory' {
        $p = New-CertFile 'nolist-a/LabApp/res/cacert.pem' @('AAA Certificate Services', 'EM DV TLS CA - G3B')
        Mock -ModuleName TCPK Get-TcpkDistrustedCaList { throw 'simulated: distrusted-ca.json missing' }
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        try {
            $w = $null
            $f = @(Test-TcpkCertBundle -Path $p -WarningAction SilentlyContinue -WarningVariable w)
            @(Get-Rule $f 'cert.compromised-ca-key').Count | Should -Be 0
            $skip = @(Get-Rule $f 'cert.parse-skipped' | Where-Object { "$($_.Title)" -match 'Distrusted-CA list not loaded' })
            $skip.Count | Should -Be 1
            "$($skip[0].Evidence)" | Should -Match 'simulated'
            (@($w) -join ' ') | Should -Match 'distrusted-CA list did not load'
            [int](& (Get-Module TCPK) { Get-TcpkScanStats }).UnreadableCount | Should -Be 0
        } finally {
            & (Get-Module TCPK) { Reset-TcpkScanStats }
        }
    }
}

Describe 'Test-TcpkCertBundle roots inside a bundle' {
    # AAA Certificate Services is a public root with a SHA-1 self-signature.
    It 'lists a SHA-1 self-signed root in a bundle as an outdated bundle root, not a SHA-1 finding' -Skip:$script:NoOpenssl {
        $p = New-CertFile 'old-a/LabApp/res/cacert.pem' @('AAA Certificate Services', 'emSign ECC Root CA - G3')
        $f = @(Test-TcpkCertBundle -Path $p)
        @(Get-Rule $f 'cert.sha1-signature').Count | Should -Be 0
        $o = @(Get-Rule $f 'cert.outdated-bundle-root')
        $o.Count | Should -Be 1
        $o[0].Severity | Should -Be 'INFO'
        $o[0].Confidence | Should -Be 'Confirmed'
        $o[0].Title | Should -Match '1 of 2 certificates'
        "$($o[0].Evidence)" | Should -Match '#1 SHA-1 self-signature'
        "$($o[0].Evidence)" | Should -Match 'AAA Certificate Services'
    }

    It 'keeps the SHA-1 rule for the same root shipped on its own' -Skip:$script:NoOpenssl {
        $p = New-CertFile 'old-b/LabApp/res/aaa.pem' @('AAA Certificate Services')
        $f = @(Test-TcpkCertBundle -Path $p)
        $h = @(Get-Rule $f 'cert.sha1-signature')
        $h.Count | Should -Be 1
        $h[0].Severity | Should -Be 'MEDIUM'
        @(Get-Rule $f 'cert.outdated-bundle-root').Count | Should -Be 0
    }

    It 'lists an expired root in a bundle as an outdated bundle root, not a HIGH expired certificate' -Skip:($script:NoOpenssl -or $script:NoCertRequest) {
        $old = New-TestCertPem -Bits 2048 -Cn 'tcpk-fixture-expired-root' -Ca -Expired
        $p = New-CertFile 'old-c/LabApp/res/cacert.pem' @('emSign ECC Root CA - G3', $old)
        $f = @(Test-TcpkCertBundle -Path $p)
        @(Get-Rule $f 'cert.expired').Count | Should -Be 0
        $o = @(Get-Rule $f 'cert.outdated-bundle-root')
        $o.Count | Should -Be 1
        "$($o[0].Evidence)" | Should -Match '#2 expired, notAfter='
        "$($o[0].Evidence)" | Should -Match 'tcpk-fixture-expired-root'
    }

    It 'still reports an expired leaf in a chain file as an expired certificate' -Skip:($script:NoOpenssl -or $script:NoCertRequest) {
        $leaf = New-TestCertPem -Bits 2048 -Cn 'tcpk-fixture-expired-leaf' -Expired
        $p = New-CertFile 'old-d/LabApp/res/server-chain.pem' @($leaf, 'emSign ECC Root CA - G3')
        $f = @(Test-TcpkCertBundle -Path $p)
        $e = @(Get-Rule $f 'cert.expired')
        $e.Count | Should -Be 1
        $e[0].Severity | Should -Be 'HIGH'
        "$($e[0].Evidence)" | Should -Match '#1 notAfter='
        "$($e[0].Evidence)" | Should -Not -Match 'emSign'
    }

    It 'keeps HIGH for an expired certificate shipped on its own' -Skip:($script:NoOpenssl -or $script:NoCertRequest) {
        $old = New-TestCertPem -Bits 2048 -Cn 'tcpk-fixture-expired-single' -Ca -Expired
        $p = New-CertFile 'old-e/LabApp/res/pinned.pem' @($old)
        $f = @(Test-TcpkCertBundle -Path $p)
        $e = @(Get-Rule $f 'cert.expired')
        $e.Count | Should -Be 1
        $e[0].Severity | Should -Be 'HIGH'
        @(Get-Rule $f 'cert.outdated-bundle-root').Count | Should -Be 0
    }
}

Describe 'Test-TcpkCertBundle key size rule' {
    It 'does not report an EC P-384 root as a weak RSA key' -Skip:$script:NoOpenssl {
        $p = New-CertFile 'ec-a/LabApp/resources/emsign-ecc-g3.pem' @('emSign ECC Root CA - G3')
        @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.weak-rsa-key').Count | Should -Be 0
    }

    It 'still reports an RSA-1024 key, also when it is not the first certificate' -Skip:($script:NoOpenssl -or $script:NoCertRequest) {
        $weak = New-TestCertPem -Bits 1024 -Cn 'tcpk-fixture-rsa1024' -Ca
        $p = New-CertFile 'ec-b/LabApp/resources/mixed.pem' @('emSign ECC Root CA - G3', $weak)
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.weak-rsa-key')
        $hits.Count | Should -Be 1
        $hits[0].Title | Should -Match '1024 bit'
        $hits[0].Title | Should -Match '1 of 2 certificates'
        "$($hits[0].Evidence)" | Should -Match '#2 PublicKey=1024 bit'
        "$($hits[0].Evidence)" | Should -Not -Match 'emSign'
    }

    # DSA used to be caught by the old size check and titled RSA. It has its own rule now.
    It 'reports a DSA-1024 key under its own rule, not as a weak RSA key' -Skip:$script:NoOpenssl {
        $d = Join-Path $script:Dir 'dsa-a/LabApp/res'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $params = Join-Path $script:Dir 'dsa-params.pem'
        $key = Join-Path $script:Dir 'dsa-key.pem'
        $crt = Join-Path $d 'legacy-dsa.pem'
        try {
            & openssl genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:1024 -out $params 2>$null | Out-Null
            & openssl genpkey -paramfile $params -out $key 2>$null | Out-Null
            & openssl req -x509 -new -key $key -subj '/CN=tcpk-fixture-dsa1024' -days 30 -sha256 -out $crt 2>$null | Out-Null
        } finally {
            Remove-Item -LiteralPath $params, $key -Force -ErrorAction SilentlyContinue
        }
        if (-not (Test-Path -LiteralPath $crt)) {
            Set-ItResult -Skipped -Because 'this openssl did not make a DSA-1024 certificate'
            return
        }
        $f = @(Test-TcpkCertBundle -Path $crt)
        @(Get-Rule $f 'cert.weak-rsa-key').Count | Should -Be 0
        $hits = @(Get-Rule $f 'cert.weak-dsa-key')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
        $hits[0].Title | Should -Match 'DSA key below 2048 bits: legacy-dsa\.pem \(1024 bit\)'
        "$($hits[0].Evidence)" | Should -Match 'PublicKey=DSA 1024 bit'
    }
}

Describe 'Test-TcpkCertBundle self-signed root rule' {
    It 'looks only at the first certificate of a chain file under a certs folder' -Skip:$script:NoOpenssl {
        $p = New-CertFile 'ss-a/LabApp/certs/server-chain.pem' @('EM DV TLS CA - G3B', 'emSign Root TLS CA - G3')
        @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.self-signed-root-shipped').Count | Should -Be 0
    }

    It 'still reports a root shipped on its own under a certs folder' -Skip:$script:NoOpenssl {
        $p = New-CertFile 'ss-b/LabApp/certs/vendor-root.pem' @('emSign Root TLS CA - G3')
        $hits = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.self-signed-root-shipped')
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'MEDIUM'
    }
}

# OpenSSL trusted-certificate format carries trust settings after the certificate. An entry
# they reject (p11-kit 'Explicitly Distrust' entries, a rejected-CAs file loaded next to the
# CA bundle) makes OpenSSL refuse any chain through it, so it must not be reported as a
# trusted compromised or removed CA, nor counted as an anchor of the file.
Describe 'Test-TcpkCertBundle OpenSSL trust settings' {
    It 'decides trust like OpenSSL for trust and reject lists, an empty trust list included' {
        $r = & (Get-Module TCPK) {
            param($der, $empty)
            $srv = '1.3.6.1.5.5.7.3.1'; $cs = '1.3.6.1.5.5.7.3.3'; $any = '2.5.29.37.0'; $mail = '1.3.6.1.5.5.7.3.4'
            function Aux($t, $r) { [pscustomobject]@{ HasAux = $true; AuxTrust = $t; AuxReject = $r } }
            $emptyInfo = Get-TcpkCertDerInfo -Der ([byte[]]($der + $empty)) -Trusted
            [ordered]@{
                plain        = Get-TcpkCertTrustVerdict -Info ([pscustomobject]@{ HasAux = $false; AuxTrust = $null; AuxReject = $null }) -PurposeOid $srv
                trustSrv     = Get-TcpkCertTrustVerdict -Info (Aux ([string[]]@($srv)) $null) -PurposeOid $srv
                trustSrvAsCs = Get-TcpkCertTrustVerdict -Info (Aux ([string[]]@($srv)) $null) -PurposeOid $cs
                trustAny     = Get-TcpkCertTrustVerdict -Info (Aux ([string[]]@($any)) $null) -PurposeOid $cs
                rejectAny    = Get-TcpkCertTrustVerdict -Info (Aux ([string[]]@($srv)) ([string[]]@($any))) -PurposeOid $srv
                rejectMail   = Get-TcpkCertTrustVerdict -Info (Aux $null ([string[]]@($mail))) -PurposeOid $srv
                aliasOnly    = Get-TcpkCertTrustVerdict -Info (Aux $null $null) -PurposeOid $srv
                emptyIsList  = ($null -ne $emptyInfo.AuxTrust -and @($emptyInfo.AuxTrust).Count -eq 0)
                emptyTrust   = Get-TcpkCertTrustVerdict -Info $emptyInfo -PurposeOid $srv
                emptyAll     = Test-TcpkCertDistrustEntry -Info $emptyInfo
            }
        } (Get-TestDer 'emSign ECC Root CA - G3') $script:AuxTrustEmpty
        $r.plain | Should -Be 'default'
        $r.trustSrv | Should -Be 'trusted'
        $r.trustSrvAsCs | Should -Be 'rejected'
        $r.trustAny | Should -Be 'trusted'
        $r.rejectAny | Should -Be 'rejected'
        $r.rejectMail | Should -Be 'default'
        $r.aliasOnly | Should -Be 'default'
        $r.emptyIsList | Should -BeTrue
        $r.emptyTrust | Should -Be 'rejected'
        $r.emptyAll | Should -BeTrue
    }

    # Pins the mirror to real OpenSSL: each variant of a lab root is checked with
    # 'openssl verify -purpose sslserver' and with TCPK's verdict for serverAuth.
    It 'agrees with openssl verify on trust and reject variants of a lab root' -Skip:$script:NoOpenssl {
        $d = Join-Path $script:Dir 'sem-a'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $rk = Join-Path $d 'r.key'; $rp = Join-Path $d 'r.pem'; $lk = Join-Path $d 'l.key'; $lc = Join-Path $d 'l.csr'; $lp = Join-Path $d 'l.pem'
        $ext = Join-Path $d 'leaf.ext'
        [IO.File]::WriteAllText($ext, "basicConstraints=CA:FALSE`nextendedKeyUsage=serverAuth`n")
        & openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $rk -out $rp -subj '/CN=tcpk-fixture-trust-root' -days 30 -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' 2>$null | Out-Null
        & openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $lk -out $lc -subj '/CN=tcpk-fixture.test' 2>$null | Out-Null
        & openssl x509 -req -in $lc -CA $rp -CAkey $rk -CAcreateserial -out $lp -days 10 -extfile $ext 2>$null | Out-Null
        if (-not (Test-Path -LiteralPath $lp)) {
            Set-ItResult -Skipped -Because 'this openssl did not make the lab root and leaf'
            return
        }
        $variants = @(
            @{ N = 'trust-server'; A = @('-addtrust', 'serverAuth') }
            @{ N = 'trust-email';  A = @('-addtrust', 'emailProtection') }
            @{ N = 'reject-any';   A = @('-addreject', 'anyExtendedKeyUsage') }
            @{ N = 'reject-email'; A = @('-addreject', 'emailProtection') }
            @{ N = 'reject-server'; A = @('-addreject', 'serverAuth') }
        )
        $rows = foreach ($v in $variants) {
            $vp = Join-Path $d "$($v.N).pem"
            & openssl x509 -in $rp @($v.A) -trustout -out $vp 2>$null | Out-Null
            $null = & openssl verify -CAfile $vp -purpose sslserver $lp 2>&1
            $ok = ($LASTEXITCODE -eq 0)
            $verdict = & (Get-Module TCPK) { param($t)
                $b = (@(Split-TcpkPemCertificates -Text $t))[0]
                "$($b.Armour)/" + (Get-TcpkCertTrustVerdict -Info (Get-TcpkCertDerInfo -Der $b.Der -Trusted) -PurposeOid '1.3.6.1.5.5.7.3.1')
            } ([IO.File]::ReadAllText($vp))
            "$($v.N): openssl=$(if ($ok) { 'OK' } else { 'refused' }) tcpk=$verdict"
        }
        $rows | Should -Be @(
            'trust-server: openssl=OK tcpk=TRUSTED CERTIFICATE/trusted'
            'trust-email: openssl=refused tcpk=TRUSTED CERTIFICATE/rejected'
            'reject-any: openssl=refused tcpk=TRUSTED CERTIFICATE/rejected'
            'reject-email: openssl=OK tcpk=TRUSTED CERTIFICATE/default'
            'reject-server: openssl=refused tcpk=TRUSTED CERTIFICATE/rejected'
        )
    }

    It 'reports an intermediate rejected with openssl -addreject anyExtendedKeyUsage as a distrust entry, not a trusted compromised CA' -Skip:$script:NoOpenssl {
        $src = New-CertFile 'rej-a/src/em-dv.pem' @('EM DV TLS CA - G3B')
        $rej = Join-Path $script:Dir 'rej-a/src/em-dv-rejected.pem'
        & openssl x509 -in $src -addreject anyExtendedKeyUsage -trustout -out $rej 2>$null | Out-Null
        $rejPem = [IO.File]::ReadAllText($rej)
        $rejPem | Should -Match 'BEGIN TRUSTED CERTIFICATE'
        $p = New-CertFile 'rej-a/LabApp/resources/ca-bundle.trust.crt' @('AAA Certificate Services', 'emSign ECC Root CA - G3', $rejPem)
        $f = @(Test-TcpkCertBundle -Path (Join-Path $script:Dir 'rej-a/LabApp'))
        @(Get-Rule $f 'cert.compromised-ca-key').Count | Should -Be 0
        $d = @(Get-Rule $f 'cert.distrust-entry')
        $d.Count | Should -Be 1
        $d[0].Severity | Should -Be 'INFO'
        $d[0].Confidence | Should -Be 'Confirmed'
        $d[0].Title | Should -Match 'EM DV TLS CA - G3B'
        $d[0].File | Should -Be $p
        $ev = "$($d[0].Evidence)"
        $ev | Should -Match 'Certificate=#3 of 3'
        $ev | Should -Match 'certSha256=42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493'
        $ev | Should -Match 'reject=\[anyExtendedKeyUsage\]'
        $ev | Should -Match 'OpenSSL refuses it for: serverAuth, clientAuth, codeSigning, emailProtection'
        "$($d[0].Description)" | Should -Match 'for every purpose'
        # The removed root next to it is still trusted, and the bundle counts two anchors, not three.
        $r = @(Get-Rule $f 'cert.removed-root-ca')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'MEDIUM'
        "$($r[0].Evidence)" | Should -Match "file name 'ca-bundle.trust.crt', 2 CA certificates(;|$)"
    }

    It 'treats a lone rejected root (a distrust file loaded next to the CA bundle) as a distrust entry' {
        $pem = ConvertTo-TrustedPem (Get-TestDer 'emSign ECC Root CA - G3') $script:AuxRejectAny
        $p = New-CertFile 'rej-b/LabApp/lib/rejected-cas.pem' @($pem)
        $f = @(Test-TcpkCertBundle -Path (Join-Path $script:Dir 'rej-b/LabApp'))
        @(Get-Rule $f 'cert.removed-root-ca').Count | Should -Be 0
        $d = @(Get-Rule $f 'cert.distrust-entry')
        $d.Count | Should -Be 1
        $d[0].Title | Should -Match 'emSign ECC Root CA - G3'
        "$($d[0].Evidence)" | Should -Match 'trust=none, reject=\[anyExtendedKeyUsage\]'
    }

    It 'judges a compromised TLS CA by serverAuth: refused there is a distrust entry, trusted there stays HIGH' {
        $emailOnly = ConvertTo-TrustedPem (Get-TestDer 'EM DV TLS CA - G3B') $script:AuxTrustEmail
        $server    = ConvertTo-TrustedPem (Get-TestDer 'EM EV TLS CA - G3C') $script:AuxTrustServer
        $aaa       = ConvertTo-TrustedPem (Get-TestDer 'AAA Certificate Services') $script:AuxTrustServer
        $p = New-CertFile 'rej-c/LabApp/res/ca-bundle.trust.crt' @($aaa, $emailOnly, $server)
        $f = @(Test-TcpkCertBundle -Path $p)
        $d = @(Get-Rule $f 'cert.distrust-entry')
        $d.Count | Should -Be 1
        $d[0].Title | Should -Match 'EM DV TLS CA - G3B'
        "$($d[0].Description)" | Should -Match 'for serverAuth, the use of this CA key'
        $k = @(Get-Rule $f 'cert.compromised-ca-key')
        $k.Count | Should -Be 1
        $k[0].Title | Should -Match 'EM EV TLS CA - G3C'
        $k[0].Severity | Should -Be 'HIGH'
        $k[0].Confidence | Should -Be 'Confirmed'
        "$($k[0].Evidence)" | Should -Match 'trust=\[serverAuth\], reject=none'
        "$($k[0].Evidence)" | Should -Match 'OpenSSL refuses it for: clientAuth, codeSigning, emailProtection'
    }

    It 'lists trust settings that do not decode as a parse gap instead of matching the certificate' {
        # OpenSSL refuses to load a file whose trust settings do not decode.
        $bad = ConvertTo-TrustedPem (Get-TestDer 'EM DV TLS CA - G3B') ([byte[]](0x02, 0x01, 0x00))
        $p = New-CertFile 'rej-d/LabApp/res/cacert.pem' @('AAA Certificate Services', 'emSign ECC Root CA - G3', $bad)
        $f = @(Test-TcpkCertBundle -Path $p)
        @(Get-Rule $f 'cert.compromised-ca-key').Count | Should -Be 0
        $gap = @(Get-Rule $f 'cert.parse-skipped' | Where-Object { "$($_.Title)" -match 'could not be fully parsed' })
        $gap.Count | Should -Be 1
        "$($gap[0].Evidence)" | Should -Match 'cacert\.pem certificate #3: trust settings after the certificate do not decode'
    }
}

Describe 'Test-TcpkCertBundle findings after report aggregation' {
    # Invoke-TcpkAudit aggregates by RuleId, Severity and Confidence and labels each finding
    # by its title text after ': '. With only the file name there, two cacert.pem copies were
    # near-duplicates and one of them vanished from the report.
    It 'keeps two copies of one bundle as two locations' {
        $parts = @('AAA Certificate Services', 'emSign ECC Root CA - G3', 'EM DV TLS CA - G3B')
        $null = New-CertFile 'agg-a/AggApp/Lib/site-packages/certifi/cacert.pem' $parts
        $null = New-CertFile 'agg-a/AggApp/Lib/site-packages/pip/_vendor/certifi/cacert.pem' $parts
        $raw = @(Test-TcpkCertBundle -Path (Join-Path $script:Dir 'agg-a/AggApp'))
        $relA = [IO.Path]::Combine('Lib', 'site-packages', 'certifi', 'cacert.pem')
        $relB = [IO.Path]::Combine('Lib', 'site-packages', 'pip', '_vendor', 'certifi', 'cacert.pem')
        $k = @(Get-Rule $raw 'cert.compromised-ca-key')
        $k.Count | Should -Be 2
        (@($k.Title) -join "`n") | Should -Match ([regex]::Escape("EM DV TLS CA - G3B in $relA "))
        (@($k.Title) -join "`n") | Should -Match ([regex]::Escape("EM DV TLS CA - G3B in $relB "))
        foreach ($rule in 'cert.compromised-ca-key', 'cert.removed-root-ca') {
            $agg = @($raw | Resolve-TcpkFindings -AggregateOnly | Where-Object { "$($_.RuleId)" -eq $rule })
            $agg.Count | Should -Be 1
            @($agg[0].Affected).Count | Should -Be 2 -Because "$rule must keep both copies"
            (@($agg[0].Affected) -join "`n") | Should -Match ([regex]::Escape($relA))
            (@($agg[0].Affected) -join "`n") | Should -Match ([regex]::Escape($relB))
        }
    }
}

Describe 'Test-TcpkCertBundle CA certificates in chain files' {
    It 'lists an expired cross-signed CA in a fullchain file as stale chain content, not a HIGH expired certificate' -Skip:($script:NoOpenssl -or $script:NoCertRequest) {
        $now = [DateTimeOffset]::UtcNow
        $sha = [System.Security.Cryptography.HashAlgorithmName]::SHA256
        $rk = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $ik = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $lk = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        try {
            $rr = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=tcpk-fixture-chain-root', $rk, $sha)
            $rr.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
            $root = $rr.CreateSelfSigned($now.AddYears(-5), $now.AddYears(5))
            $ir = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=tcpk-fixture-cross-signed-ca', $ik, $sha)
            $ir.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
            $cross = $ir.Create($root, $now.AddYears(-4), $now.AddYears(-1), [byte[]](1, 2, 3, 4))
            $lr = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=tcpk-fixture.test', $lk, $sha)
            $lr.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
            $leaf = $lr.Create($root, $now.AddDays(-10), $now.AddYears(1), [byte[]](5, 6, 7, 8))
            $p = New-CertFile 'xchain-a/ChainApp/resources/tls/fullchain.pem' @((ConvertTo-TestPem $leaf.RawData), (ConvertTo-TestPem $cross.RawData))
        } finally { $rk.Dispose(); $ik.Dispose(); $lk.Dispose() }
        $f = @(Test-TcpkCertBundle -Path $p)
        @(Get-Rule $f 'cert.expired').Count | Should -Be 0
        $o = @(Get-Rule $f 'cert.outdated-bundle-root')
        $o.Count | Should -Be 1
        $o[0].Severity | Should -Be 'INFO'
        $o[0].Title | Should -Match '1 of 2 certificates'
        "$($o[0].Evidence)" | Should -Match '#2 expired, notAfter='
        "$($o[0].Evidence)" | Should -Match 'tcpk-fixture-cross-signed-ca'
        "$($o[0].Evidence)" | Should -Match 'CA certificate issued by .*tcpk-fixture-chain-root'
    }

    # EM DV TLS CA - G3B with emSign Root TLS CA - G3 (its issuer) and AAA Certificate Services
    # (the root of its Sectigo cross-sign) is a chain-completion file: two roots and no leaf,
    # but one certificate is issued by another certificate of the file.
    It 'treats an intermediate shipped with both roots of its cross-sign as a chain file, not a trust bundle' {
        $p = New-CertFile 'xsign-a/App/tls/chain.pem' @('EM DV TLS CA - G3B', 'emSign Root TLS CA - G3', 'AAA Certificate Services')
        $k = @(Get-Rule (Test-TcpkCertBundle -Path $p) 'cert.compromised-ca-key')
        $k.Count | Should -Be 1
        $k[0].Severity | Should -Be 'MEDIUM'
        $k[0].Confidence | Should -Be 'Inferred'
        "$($k[0].Evidence)" | Should -Match 'Bundle=no'
    }
}

Describe 'Test-TcpkCertBundle openssl input' {
    It 'never hands openssl a file that holds only an encrypted key, and rates a legacy encrypted key MEDIUM' {
        $d = Join-Path $script:Dir 'key-a/LabApp/res'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        # Built at run time: random bytes in the legacy OpenSSL encrypted-key layout.
        $rnd = New-Object byte[] 96
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rnd)
        $dash = '-' * 5
        $key = "$($dash)BEGIN RSA PRIVATE KEY$dash`nProc-Type: 4,ENCRYPTED`nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF`n`n" +
               [Convert]::ToBase64String($rnd) + "`n$($dash)END RSA PRIVATE KEY$dash`n"
        [IO.File]::WriteAllText((Join-Path $d 'client-key.pem'), $key)
        Set-OpensslDouble
        $f = @(Test-TcpkCertBundle -Path $d)
        Should -Invoke -ModuleName TCPK Get-TcpkOpensslCertFacts -Times 0 -Exactly
        $k = @(Get-Rule $f 'cert.embedded-private-key')
        $k.Count | Should -Be 1
        $k[0].Severity | Should -Be 'MEDIUM'
        "$($k[0].Evidence)" | Should -Match 'password-encrypted'
        "$($k[0].Evidence)" | Should -Match "1 with a legacy 'Proc-Type: 4,ENCRYPTED' header"

        # One key in the clear next to it keeps the file HIGH.
        $plain = "$($dash)BEGIN EC PRIVATE KEY$dash`n" + [Convert]::ToBase64String($rnd) + "`n$($dash)END EC PRIVATE KEY$dash`n"
        [IO.File]::WriteAllText((Join-Path $d 'client-key.pem'), $key + $plain)
        $k = @(Get-Rule (Test-TcpkCertBundle -Path $d) 'cert.embedded-private-key')
        $k[0].Severity | Should -Be 'HIGH'
        "$($k[0].Evidence)" | Should -Match '2 key block\(s\), 1 in the clear'
    }

    It 'feeds each certificate to openssl as one CERTIFICATE block on stdin, also from DER and without trust settings' {
        $d = Join-Path $script:Dir 'stdin-a/LabApp/res'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $d 'root.cer'), [byte[]](Get-TestDer 'emSign ECC Root CA - G3'))
        $null = New-CertFile 'stdin-a/LabApp/res/trusted.pem' @((ConvertTo-TrustedPem (Get-TestDer 'emSign Root TLS CA - G3') $script:AuxTrustServer))
        Set-OpensslDouble
        $null = @(Test-TcpkCertBundle -Path $d)
        Should -Invoke -ModuleName TCPK Get-TcpkOpensslCertFacts -Times 2 -Exactly
        Should -Invoke -ModuleName TCPK Get-TcpkOpensslCertFacts -Times 2 -Exactly -ParameterFilter {
            $Pem -match '^-----BEGIN CERTIFICATE-----\n' -and $Pem -notmatch 'TRUSTED' -and
            ([regex]::Matches($Pem, 'BEGIN CERTIFICATE')).Count -eq 1
        }
        # The block for the TRUSTED entry carries the certificate only, not its trust settings.
        $script:WantB64 = [Convert]::ToBase64String([byte[]](Get-TestDer 'emSign Root TLS CA - G3'))
        Should -Invoke -ModuleName TCPK Get-TcpkOpensslCertFacts -Times 1 -Exactly -ParameterFilter {
            ($Pem -replace '-----[^-]+-----', '' -replace '\s', '') -eq $script:WantB64
        }
    }

    It 'stops at the check budget inside a large bundle and records where' {
        $p = New-CertFile 'budget-a/LabApp/res/cacert.pem' @('AAA Certificate Services', 'emSign ECC Root CA - G3', 'emSign Root TLS CA - G3')
        Set-OpensslDouble
        $script:BudgetCalls = 0
        # The file-level check and certificate #1 pass, certificate #2 hits the budget.
        Mock -ModuleName TCPK Test-TcpkCheckBudgetExpired { $script:BudgetCalls++; return ($script:BudgetCalls -gt 2) }
        & (Get-Module TCPK) { Reset-TcpkScanStats }
        try {
            $null = @(Test-TcpkCertBundle -Path $p)
            Should -Invoke -ModuleName TCPK Get-TcpkOpensslCertFacts -Times 1 -Exactly
            $stats = & (Get-Module TCPK) { Get-TcpkScanStats }
            [int]$stats.BudgetStoppedCount | Should -Be 1
            (@($stats.BudgetStoppedSample) -join "`n") | Should -Match 'at certificate #2 of 3'
        } finally {
            & (Get-Module TCPK) { Reset-TcpkScanStats }
        }
    }
}

Describe 'Test-TcpkCertBundle coverage' {
    It 'scans bundles in folders named like a Linux OS store when they ship inside the audited tree' {
        $parts = @('AAA Certificate Services', 'emSign ECC Root CA - G3', 'EM DV TLS CA - G3B')
        $null = New-CertFile 'os-a/OsApp/mingw64/etc/ssl/certs/ca-bundle.crt' $parts
        $null = New-CertFile 'os-a/OsApp/resources/ca-certificates/cacert.pem' $parts
        $null = New-CertFile 'os-b/ca-certificates/LabApp/res/cacert.pem' $parts
        @(Get-Rule (Test-TcpkCertBundle -Path (Join-Path $script:Dir 'os-a/OsApp')) 'cert.compromised-ca-key').Count | Should -Be 2
        @(Get-Rule (Test-TcpkCertBundle -Path (Join-Path $script:Dir 'os-b/ca-certificates/LabApp')) 'cert.compromised-ca-key').Count | Should -Be 1
    }

    It 'skips the host OS CA store by absolute path and lists what it skipped' -Skip:(($env:OS -eq 'Windows_NT') -or -not (Test-Path -LiteralPath '/etc/ssl/certs')) {
        if (-not @(Get-ChildItem -LiteralPath '/etc/ssl/certs' -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.pem', '.crt' }).Count) {
            Set-ItResult -Skipped -Because '/etc/ssl/certs holds no .pem or .crt file on this host'
            return
        }
        $f = @(Test-TcpkCertBundle -Path '/etc/ssl/certs')
        $gap = @(Get-Rule $f 'cert.parse-skipped' | Where-Object { "$($_.Title)" -match 'not evaluated' })
        @($f | Where-Object { "$($_.RuleId)" -ne 'cert.parse-skipped' }).Count | Should -Be 0
        $gap.Count | Should -Be 1
        "$($gap[0].Evidence)" | Should -Match '^/etc/ssl/certs/.*host OS trust store'
    }

    It 'reads certificates inside PKCS#7 containers and a cacerts.txt bundle' {
        $list = New-Object 'System.Collections.Generic.List[byte[]]'
        $list.Add([byte[]](Get-TestDer 'EM DV TLS CA - G3B'))
        $p7 = New-TestPkcs7 $list
        $d = Join-Path $script:Dir 'p7-a/LabApp/certs'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $d 'EMDVTLSCAG3B.p7c'), $p7)
        [IO.File]::WriteAllBytes((Join-Path $d 'em-dv-chain.crt'), $p7)
        [IO.File]::WriteAllText((Join-Path $d 'em-dv-pkcs7.pem'), (ConvertTo-ArmouredPem $p7 'PKCS7'))
        [IO.File]::WriteAllBytes((Join-Path $d 'broken.p7b'), [byte[]](0x04, 0x02, 0x00, 0x00))
        $null = New-CertFile 'p7-a/LabApp/httplib2/cacerts.txt' @('AAA Certificate Services', 'emSign ECC Root CA - G3', 'EM DV TLS CA - G3B')
        $f = @(Test-TcpkCertBundle -Path (Join-Path $script:Dir 'p7-a/LabApp'))
        $k = @(Get-Rule $f 'cert.compromised-ca-key')
        $k.Count | Should -Be 4
        $titles = @($k.Title) -join "`n"
        foreach ($n in 'EMDVTLSCAG3B.p7c', 'em-dv-chain.crt', 'em-dv-pkcs7.pem', 'cacerts.txt') { $titles | Should -Match ([regex]::Escape($n)) }
        $gap = @(Get-Rule $f 'cert.parse-skipped' | Where-Object { "$($_.Title)" -match 'could not be fully parsed' })
        "$($gap[0].Evidence)" | Should -Match 'broken\.p7b certificate #1: not a DER PKCS#7'
    }

    It 'reads the PKCS#7 that openssl crl2pkcs7 writes' -Skip:$script:NoOpenssl {
        $src = New-CertFile 'p7-b/src/em-ov.pem' @('EM OV TLS CA - G3C')
        $d = Join-Path $script:Dir 'p7-b/LabApp/certs'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        & openssl crl2pkcs7 -nocrl -certfile $src -outform DER -out (Join-Path $d 'EMOVTLSCAG3C.p7b') 2>$null | Out-Null
        & openssl crl2pkcs7 -nocrl -certfile $src -out (Join-Path $d 'em-ov.p7b.pem') 2>$null | Out-Null
        $k = @(Get-Rule (Test-TcpkCertBundle -Path $d) 'cert.compromised-ca-key')
        $k.Count | Should -Be 2
        (@($k.Title) -join "`n") | Should -Match 'EM OV TLS CA - G3C in EMOVTLSCAG3C\.p7b'
    }

    It 'names a file above the size cap in an INFO finding as not read' {
        $p = New-CertFile 'big-c/LabApp/resources/cacert.pem' @('EM EV TLS CA - G3C')
        $old = & (Get-Module TCPK) { $script:TcpkCertFileMaxBytes }
        try {
            & (Get-Module TCPK) { $script:TcpkCertFileMaxBytes = 512; Reset-TcpkScanStats }
            $f = @(Test-TcpkCertBundle -Path (Split-Path $p -Parent))
            $gap = @(Get-Rule $f 'cert.parse-skipped' | Where-Object { "$($_.Title)" -match 'not evaluated' })
            $gap.Count | Should -Be 1
            "$($gap[0].Evidence)" | Should -Match ([regex]::Escape($p))
            "$($gap[0].Evidence)" | Should -Match 'not read at all'
        } finally {
            & (Get-Module TCPK) { param($v) $script:TcpkCertFileMaxBytes = $v; Reset-TcpkScanStats } $old
        }
    }
}
