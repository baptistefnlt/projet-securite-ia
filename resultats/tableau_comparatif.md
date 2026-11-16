# Tableau comparatif : Semgrep et IA locale sur DVWA

Modèle : qwen2.5-coder:7b (digest dae161e27b0e, Ollama 0.40.16), température 0, 3 passage(s) par unité.  
Semgrep 1.185.0, règles PHP du dépôt semgrep-rules (a5ad171 2026-11-10).  
DVWA : commit a1978a2 2026-10-18. Consigne : empreinte 9da568d1578dfb42. Analyse du 2026-11-16T17:01:53.

| categorie | OWASP 2025 | niveau | faille attendue | Semgrep | IA locale | Semgrep après vérif. | IA locale après vérif. | Semgrep : hors catégorie | IA locale : hors catégorie |
|---|---|---|---|---|---|---|---|---|---|
| Injection SQL | A05:2025 Injection | low | oui | trouvée | trouvée | trouvée | trouvée | 0 | 0 |
| Injection SQL | A05:2025 Injection | medium | oui | manquée | trouvée | manquée | trouvée | 0 | 0 |
| Injection SQL | A05:2025 Injection | high | oui | manquée | trouvée | manquée | trouvée | 0 | 0 |
| Injection SQL | A05:2025 Injection | impossible | non (témoin) | aucune alerte | aucune alerte | — | — | — | — |
| XSS réfléchi | A05:2025 Injection | low | oui | manquée | manquée | manquée | trouvée | 0 | 1 |
| XSS réfléchi | A05:2025 Injection | medium | oui | manquée | manquée | manquée | trouvée | 0 | 1 |
| XSS réfléchi | A05:2025 Injection | high | oui | manquée | manquée | manquée | trouvée | 0 | 1 |
| XSS réfléchi | A05:2025 Injection | impossible | non (témoin) | aucune alerte | aucune alerte | — | — | — | — |
| Injection de commande | A05:2025 Injection | low | oui | trouvée | trouvée | trouvée | trouvée | 4 | 0 |
| Injection de commande | A05:2025 Injection | medium | oui | trouvée | trouvée | trouvée | trouvée | 4 | 0 |
| Injection de commande | A05:2025 Injection | high | oui | trouvée | trouvée | trouvée | trouvée | 4 | 0 |
| Injection de commande | A05:2025 Injection | impossible | non (témoin) | 6 fausse(s) alerte(s) | 1 fausse(s) alerte(s) | — | — | — | — |
| Inclusion de fichier | A05:2025 Injection | low | oui | trouvée | manquée | trouvée | trouvée | 0 | 1 |
| Inclusion de fichier | A05:2025 Injection | medium | oui | trouvée | manquée | trouvée | trouvée | 0 | 1 |
| Inclusion de fichier | A05:2025 Injection | high | oui | trouvée | manquée | trouvée | trouvée | 1 | 1 |
| Inclusion de fichier | A05:2025 Injection | impossible | non (témoin) | 1 fausse(s) alerte(s) | 1 fausse(s) alerte(s) | — | — | — | — |
| Upload de fichier | A06:2025 Insecure Design | low | oui | manquée | manquée | manquée | partielle | 0 | 2 |
| Upload de fichier | A06:2025 Insecure Design | medium | oui | manquée | manquée | manquée | partielle | 0 | 2 |
| Upload de fichier | A06:2025 Insecure Design | high | oui | manquée | manquée | manquée | manquée | 0 | 0 |
| Upload de fichier | A06:2025 Insecure Design | impossible | non (témoin) | 1 fausse(s) alerte(s) | aucune alerte | — | — | — | — |

## Synthèse

- **Semgrep** : faille attendue trouvée sur 7 des 15 unités vulnérables ; alerte(s) sur 3 des 5 témoins sûrs (8 fausses alertes au total) ; après vérification humaine : 7 trouvées sur 15.
- **IA locale** : faille attendue trouvée sur 6 des 15 unités vulnérables ; alerte(s) sur 2 des 5 témoins sûrs (2 fausses alertes au total) ; après vérification humaine : 12 trouvées et 2 partielles sur 15 ; résultat identique sur les 3 passages pour 15 des 15 unités vulnérables.

25 alertes distinctes dans a_verifier.csv, dont 25 qualifiées à la main (verdicts.csv).
