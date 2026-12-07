# HTTPdis 0.8.0

Adds an optional OAuth authorization server for pre-registered public clients.
It supports Authorization Code with mandatory PKCE S256, opaque access tokens,
rotating refresh tokens, resource discovery and durable grant revocation.

Install with `python -m pip install 'httpdis[auth,oauth]==0.8.0'` on Python 3.10
or later. Base HTTPdis interpreter compatibility remains unchanged. Existing
Basic authentication, browser sessions and API keys keep their behavior.

OAuth is not enabled automatically. The application supplies HTTPS routes,
login and consent, CSRF protection, rate limits, clients and permission policy.
See the [OAuth provider guide](oauth.md) for the complete integration contract.
This profile does not support OpenID Connect, dynamic client registration,
client secrets, JWT, implicit/password grants or federation.

Applications with pinned dependencies must update their pins and rebuild their
packages or images to distribute this version. Applications using an installed
compatible dependency can upgrade HTTPdis and restart their processes. Enabling
OAuth also requires application integration; installing the library alone is
not enough.

## Français

Ajoute un serveur OAuth optionnel pour des clients publics préenregistrés :
Authorization Code avec PKCE S256 obligatoire, jetons opaques, renouvellement
avec rotation, découverte de la ressource et révocation persistante.

Installer avec `python -m pip install 'httpdis[auth,oauth]==0.8.0'` sous Python
3.10 ou plus récent. La compatibilité Python du socle HTTPdis reste inchangée,
ainsi que le fonctionnement de Basic, des sessions et des clés API existantes.

OAuth nécessite une intégration explicite dans l’application : routes HTTPS,
connexion et consentement, protection CSRF, limites de débit, clients et droits.
Ce profil ne fournit pas OpenID Connect, l’enregistrement dynamique des clients,
les secrets client, JWT, les flux implicite/mot de passe ou la fédération.

Mettre à jour les dépendances figées puis reconstruire les paquets ou images
concernés. Pour une dépendance installée séparément et compatible, mettre HTTPdis
à jour puis redémarrer les processus. L’installation seule n’active pas OAuth.
