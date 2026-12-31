# Démonstration concrète du PEP Zero Trust

## Objectif

Cette démonstration montre un point d'application de politique (*Policy Enforcement Point*, PEP) local. Il protège la lecture de fichiers sous une racine définie en demandant une décision au moteur de politiques avant de lire le contenu.

## Exécution

Depuis la racine du dépôt :

```bash
python -m pip install -e ".[dev]"
python examples/demo_protected_files.py
pytest -q
ruff check .
```

## Scénarios

| Sujet | Ressource | Résultat attendu | Pourquoi |
|---|---|---|---|
| `agent:research` | `docs/public.txt` | Autorisé | Règle `allow` explicite |
| `agent:research` | `secrets/credentials.txt` | Refusé | Règle `deny` explicite |
| `agent:research` | `docs/not-listed.txt` | Refusé | Refus par défaut |
| `agent:research` | `../outside.txt` | Refusé avant lecture | Traversée de chemin invalide |
| `agent:research` | lien symbolique vers un fichier externe | Refusé | La cible résolue sort de la racine protégée |

Le journal d'audit contient la décision, le sujet déclaré, l'action, la ressource et le motif. Il ne contient pas le contenu du fichier.

## Ce que cette preuve démontre

- L'accès autorisé passe par le point d'application et le moteur de décision.
- Une décision de refus empêche le service de retourner le contenu du fichier.
- Les ressources sans règle sont refusées.
- Les tentatives de traversée de chemin et les liens symboliques qui sortent de la racine sont rejetés.
- Les décisions sont journalisables sans recopier les données protégées.

## Limites à présenter honnêtement

- Le sujet `agent:research` est fourni par le code appelant : ce prototype **n'authentifie pas l'identité**. En production, il faut obtenir l'identité depuis une frontière de confiance (par exemple une session authentifiée ou un jeton vérifié), et ne pas accepter un sujet arbitraire envoyé par un client.
- Le contrôle de chemin basé sur `pathlib` ne supprime pas toutes les courses TOCTOU entre la résolution du chemin et son ouverture. Pour une protection renforcée contre un adversaire local, employer des primitives système adaptées (descripteurs de répertoire, `openat`/`O_NOFOLLOW` sur Linux) et tester la sémantique sur le système cible.
- Il s'agit d'un PEP applicatif pour la lecture de fichiers, pas d'un remplacement des permissions Unix, d'un bac à sable, ni d'une plateforme Zero Trust de production.
- Les identifiants et secrets présents dans `examples/demo_files` sont des données fictives de démonstration.

## Suite logique

1. Ajouter une interface HTTP locale qui utilise ce même service sans exposer de chemin arbitraire.
2. Authentifier le client avant de construire la demande d'autorisation.
3. Ajouter une journalisation JSONL horodatée et des tests de non-régression.
4. À plus long terme, intégrer un outil MCP qui délègue ses accès au PEP au lieu de lire directement les fichiers.
