# HTTPdis 0.8.2

`LocalAuthService` now supports single-use operation tokens. Bind each
operation to an audience, tenant, scope and target. Supply an authorization
callback at issuance and consumption. A successful check consumes the token
before the application runs the operation. Reconcile an uncertain outcome
before issuing a replacement.

Call `list_sessions(secret, csrf)` to show the current account’s active
sessions. Use the returned management ID with `revoke_session` to end
another session of that account. Use `logout` for the current session.
Independent API tokens keep their existing permissions. Applications must
still expose their own protected routes.

## Français

`LocalAuthService` prend en charge les jetons à usage unique. Chaque jeton
désigne un service destinataire, un locataire, une portée et une cible.
L’application vérifie les droits à l’émission et à la consommation. Le jeton
est consommé avant l’opération. Si son résultat est incertain, vérifiez-le
avant d’émettre un autre jeton.

`list_sessions(secret, csrf)` affiche les sessions actives du compte.
Passez l’identifiant de gestion à `revoke_session` pour fermer une autre
session de ce compte. Pour la session courante, utilisez `logout`. Les
jetons d’API indépendants conservent leurs droits. L’application reste
responsable de la protection de ses routes.
