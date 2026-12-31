# Démonstration concrète du PEP Zero Trust

## Objectif

Cette démonstration montre un point d'application de politique (*Policy Enforcement Point*, PEP) local. Il protège la lecture de fichiers sous une racine configurée en demandant une décision au moteur de politiques avant d'ouvrir la cible. Un audit préalable est obligatoire : si l'écriture de la décision échoue, le fichier n'est pas ouvert.

## Exécution

Depuis la racine du dépôt, dans un environnement virtuel Python 3.11+ sous Linux/POSIX :

```bash
python -m pip install -e ".[dev]"
python examples/demo_protected_files.py
python -m pytest
python -m ruff check .
```

## Scénarios

| Sujet | Ressource | Résultat attendu | Pourquoi |
|---|---|---|---|
| `agent:research` | `docs/public.txt` | Autorisé | Règle `allow` explicite |
| `agent:research` | `secrets/credentials.txt` | Refusé | Règle `deny` explicite |
| `agent:research` | `docs/not-listed.txt` | Refusé | Refus par défaut |
| `agent:research` | `../outside.txt` | Rejeté avant ouverture | Traversée de chemin invalide |
| `agent:research` | lien symbolique dans le périmètre | Rejeté | Les composants symboliques sont refusés |
| `agent:research` | fichier non régulier ou supérieur à 1 Mio | Rejeté | Limitation du type et de la taille |

Le journal d'audit contient la décision, le sujet, l'action, la ressource et le motif. Il ne contient pas le contenu du fichier ni de jeton d'API.

## Ce que cette preuve démontre

- L'accès autorisé passe par le point d'application et le moteur de décision.
- Une décision de refus empêche le service de retourner le contenu du fichier.
- Les ressources sans règle sont refusées.
- Les chemins ambigus, les liens symboliques, les fichiers non réguliers et les lectures trop volumineuses sont rejetés.
- Les lectures protégées nécessitent une écriture préalable dans le puits d'audit ; si elle échoue, le fichier n'est pas ouvert.
- Les décisions sont journalisables sans recopier les données protégées.

## Limites à présenter honnêtement

- La démonstration directe utilise un sujet fourni par le code appelant : elle n'authentifie pas l'identité. L'adaptateur HTTP mappe un jeton Bearer configuré côté serveur à un sujet fixe, mais ne constitue pas un fournisseur d'identité complet.
- L'accès par descripteurs de répertoire et `O_NOFOLLOW` renforce la résistance aux liens symboliques et aux courses de remplacement sur les systèmes POSIX pris en charge. La racine protégée et ses répertoires parents doivent néanmoins rester sous le contrôle d'un administrateur de confiance.
- Le puits d'audit de démonstration écrit sur la sortie standard : il n'est ni durable ni inviolable.
- Ce PEP applicatif ne remplace pas les permissions Unix, un bac à sable, l'isolation des processus ou les contrôles réseau. Il ne protège que les opérations qui passent par lui.
- Les fichiers de `examples/demo_files` contiennent uniquement des données fictives.

## Suite logique

1. Ajouter une intégration MCP réelle autour d'un outil de test local, en imposant le PEP avant chaque appel.
2. Ajouter un backend d'audit durable et contrôlé en accès, avec des tests d'indisponibilité, de rotation et de reprise.
3. Définir la gestion des identités et du cycle de vie des jetons avant tout déploiement hors boucle locale.
4. Construire des scénarios isolés pour mesurer les refus d'accès, les détections et les faux positifs.
