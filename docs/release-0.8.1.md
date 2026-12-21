# httpdis 0.8.1

Security maintenance release for the optional OAuth provider. The `oauth` extra
now requires OAuthlib 4.0.1 or later (below 5), which fixes CVE-2026-49272 and
PYSEC-2026-4114. HTTPdis only uses the Authorization Code grant with mandatory
PKCE S256, so the device-code flow covered by CVE-2026-49272 is not exposed by
HTTPdis itself; the update removes the vulnerable version from installations.

The base package, its dependencies and legacy interpreter support are unchanged.
Install with `python -m pip install 'httpdis[auth,oauth]==0.8.1'` on Python 3.10
or later, then rebuild the application image or restart the service.

## Français

Version de maintenance de sécurité pour le fournisseur OAuth optionnel. L’extra
`oauth` exige désormais OAuthlib 4.0.1 ou plus récent (avant 5), qui corrige
CVE-2026-49272 et PYSEC-2026-4114. HTTPdis n’utilise que le flux Authorization
Code avec PKCE S256 obligatoire : le flux device code visé par CVE-2026-49272
n’est pas exposé par HTTPdis, mais la mise à jour retire la version vulnérable
des installations. Le paquet de base et la prise en charge des anciens
interpréteurs ne changent pas.
