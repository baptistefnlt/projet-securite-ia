# Kit de démo — IA et cybersécurité

Projet de sécurité M2 MIAGE-SID (F. Pascale) — Baptiste Fumeron-Lecomte, Mouad Sahraoui Doukkali.

Question de la démo : **un modèle d'IA local trouve-t-il mieux les failles qu'un outil d'analyse classique ?**
Le même code DVWA passe par Semgrep et par un modèle local (Ollama), puis on compare et on vérifie une faille dans DVWA.

## Contenu

| Fichier | Rôle | Qui s'en sert | Où | Quand |
| --- | --- | --- | --- | --- |
| `install.sh` | Installe et configure tout le lab : Docker, DVWA isolé en local, Semgrep et ses règles, Ollama et le modèle, puis teste | Baptiste | Machine du lab : VM Ubuntu/Debian sur le PC le plus puissant | Lun 16 au soir ; rejoué jeu 19 sur une VM vierge en filmant avec OBS |
| `consigne.txt` | Consigne donnée au modèle, identique pour chaque fichier | Baptiste et Mouad la figent ensemble, puis on n'y touche plus | Lue par `analyse.py` | Figée mar 17 (20 min) |
| `analyse.py` | Prépare les 20 unités de code, lance Semgrep et le modèle, enregistre tout | Baptiste | Machine du lab | Mar 17 au soir (tourne la nuit) ; Mouad le relance une fois avant la soutenance |
| `compare.py` | Construit le tableau comparatif et la liste des alertes à vérifier, avec les verdicts humains | Baptiste le lance ; Mouad lit le résultat | N'importe quel PC avec python3 et le dossier `resultats/` | Après chaque analyse ou changement de verdict |
| `verdicts.csv` | Verdict humain justifié pour chaque alerte à qualifier (mauvais CWE, partielle, doublon, fausse alerte…) | Pré-rempli par Baptiste, validé par Mouad | Dossier du kit, lu par `compare.py` | Relu et validé jeu 19 |
| `README.md` | Ce mode d'emploi | Les deux | — | — |

Ce que chaque élément devient dans les livrables :

| Élément | Rapport | Soutenance |
| --- | --- | --- |
| `install.sh` | Partie 4 « Script shell documenté » (Baptiste) : un paragraphe par bloc 1 à 6 ; code complet en annexe | Vidéo, étape 1 |
| `consigne.txt` | Partie 3 « Mise en œuvre et test » (protocole) ; texte complet en annexe | Slide 6 |
| `analyse.py` + `resultats/unites/`, `resultats/brut/` | Partie 3 (protocole) ; résultats bruts en annexe | Vidéo, étapes 2 à 4 |
| `resultats/tableau_comparatif.md` | Partie 5 « Utilisation et résultats » (Mouad) | Slide 8, vidéo étape 6 |
| `resultats/a_verifier.csv` + `verdicts.csv` | Partie 5 : chiffre strict et chiffre après vérification humaine ; annexe D | Slide 8, questions |
| `resultats/meta.json` | Partie 3 : versions exactes, pour la reproductibilité | — |
| DVWA dans le navigateur | Partie 5 : vérification de l'injection SQL niveau low, avec captures (Mouad) | Vidéo, étape 5 |

## Mode d'emploi (howto)

Prérequis : une VM Debian 12 ou Ubuntu 22.04+ avec 10 Go de RAM, 4 cœurs, 30 Go de disque, et un accès Internet pour l'installation seulement.

1. Copier le dossier du kit dans la VM, par exemple dans `~/lab-ia-cyber`.
2. Installer le lab :
   ```bash
   cd ~/lab-ia-cyber && chmod +x install.sh && ./install.sh
   ```
   Résultat attendu : six blocs « OK » et le message « Lab prêt ». Sur machine faible : `MODELE=qwen2.5-coder:3b ./install.sh`.
3. Lancer l'analyse complète (5 catégories × 4 niveaux × 3 passages, environ 1 à 2 h sur CPU) :
   ```bash
   nohup .venv/bin/python analyse.py > analyse.log 2>&1 &
   tail -f analyse.log
   ```
   Le script reprend là où il s'est arrêté si on le relance.
   Plan B : `.venv/bin/python analyse.py --niveaux low impossible --passages 1`
4. Construire le tableau (les verdicts de `verdicts.csv` sont repris automatiquement) :
   ```bash
   .venv/bin/python compare.py
   ```
   Résultat : `resultats/tableau_comparatif.md` et `resultats/a_verifier.csv`.
5. Relire chaque ligne de `a_verifier.csv` (colonnes « verdict » et « commentaire ») ; en cas de désaccord, corriger la ligne correspondante de `verdicts.csv` et relancer `compare.py`.
6. Vérifier l'exploitabilité dans DVWA : ouvrir http://127.0.0.1:4280 (admin / password), niveau low, page « SQL Injection », saisir `1' OR '1'='1` : tous les utilisateurs s'affichent. Faire des captures.
7. Arrêter DVWA : `sudo docker compose -f dvwa-compose.yml down`

## Choix de méthode à expliquer dans le rapport

- **Unités d'analyse.** Dans DVWA, l'opération dangereuse est souvent dans `index.php` (l'`include` de l'inclusion de fichier, l'affichage de `$html`), pas dans `source/<niveau>.php`. Chaque unité est donc `index.php` avec le fichier du niveau inséré à la place de son `require_once`, comme le fait PHP. Les deux outils reçoivent exactement le même code.
- **Vérité terrain.** Niveaux low, medium et high : la faille de la catégorie est présente. Niveau impossible : code sûr, témoin ; toute alerte y est une fausse alerte.
- **Correspondance CWE.** Liste des CWE acceptés par catégorie en tête de `compare.py`.
- **Reproductibilité.** Température 0, graine fixe (42), 3 passages, versions et empreinte de la consigne dans `meta.json`.
- **Limite connue.** Semgrep ne fait pas d'analyse inter-fichiers dans sa version libre. Les fonctions de DVWA définies ailleurs (`dvwaHtmlEcho`...) ne sont visibles par aucun des deux outils.

## Règles d'éthique appliquées par le kit

- Tout en local : Semgrep avec `--metrics=off` et des règles locales, Ollama sur 127.0.0.1.
- DVWA publié sur 127.0.0.1 seulement ; `install.sh` s'arrête si le port écoute ailleurs.
- Seule cible : DVWA, dans notre lab (article 323-1 du Code pénal).
- Licences à citer : DVWA (GPL-3.0), Semgrep (LGPL-2.1), règles Semgrep (Semgrep Rules License v1.0), Ollama (MIT), Qwen2.5-Coder 7B (Apache 2.0 ; la version 3B a une licence différente, à vérifier si plan B).
