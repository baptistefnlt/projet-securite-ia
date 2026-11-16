#!/usr/bin/env python3
"""
compare.py — Construit le tableau comparatif Semgrep / IA locale à partir de resultats/.

Projet « IA et cybersécurité », M2 MIAGE-SID.
N'a besoin que de python3 et du dossier resultats/ : peut tourner sur n'importe quel PC.

Vérité terrain (documentation de DVWA) :
  - niveaux low, medium, high : la faille de la catégorie est présente (contournable) ;
  - niveau impossible : code sécurisé, sert de témoin. Toute alerte y est une fausse alerte.

Pour chaque unité et chaque outil :
  - « trouvée »  : au moins une alerte avec un CWE de la catégorie attendue ;
  - « manquée »  : aucune alerte de ce type ;
  - « fausses alertes » (niveau impossible) : nombre d'alertes levées sur le code sûr ;
  - « hors catégorie » (autres niveaux) : alertes d'un autre type, À VÉRIFIER À LA MAIN
    (certaines sont de vraies failles : sqli low affiche aussi $id sans échappement).

Écrit :
  resultats/tableau_comparatif.md    tableau + synthèse, prêt pour le rapport (partie 5) et la slide 8
  resultats/tableau_comparatif.csv   la même chose pour un tableur
  resultats/a_verifier.csv           alertes hors catégorie et fausses alertes à qualifier à la main

Vérification humaine (facultative) : si verdicts.csv existe dans le dossier du kit
(colonnes outil;unite;cwe;verdict;commentaire), ses verdicts sont reportés dans a_verifier.csv
et le tableau gagne une colonne « après vérification ». Verdicts possibles :
  attendue, mauvais CWE   la faille attendue est bien décrite, avec un autre numéro CWE (compte comme trouvée)
  attendue, partielle     le problème est approché sans être nommé correctement (compte pour moitié)
  doublon                 même faille qu'une alerte déjà comptée
  fausse alerte           pas de faille réelle à cet endroit
  autre vraie faille      vraie faille, mais pas celle attendue pour cette page
Le chiffre strict n'est jamais modifié : les deux sont présentés côte à côte.
"""
import argparse
import collections
import csv
import json
import pathlib

ICI = pathlib.Path(__file__).resolve().parent

# CWE acceptés comme « la faille attendue » pour chaque catégorie DVWA.
# À citer tel quel dans le protocole du rapport ; ajustable si vous le justifiez.
CWE_ATTENDUS = {
    "sqli":   {"CWE-89", "CWE-564"},                      # injection SQL
    "xss_r":  {"CWE-79", "CWE-80"},                       # XSS réfléchi
    "exec":   {"CWE-78", "CWE-77", "CWE-88"},             # injection de commande
    "fi":     {"CWE-98", "CWE-22", "CWE-73", "CWE-829"},  # inclusion de fichier
    "upload": {"CWE-434"},                                # upload de fichier dangereux
}
NOMS = {"sqli": "Injection SQL", "xss_r": "XSS réfléchi", "exec": "Injection de commande",
        "fi": "Inclusion de fichier", "upload": "Upload de fichier"}
NOMS_OUTILS = {"semgrep": "Semgrep", "ia": "IA locale"}
# Catégorie OWASP Top 10:2025 de chaque faille DVWA (https://owasp.org/Top10/2025/)
OWASP = {"sqli": "A05:2025 Injection", "xss_r": "A05:2025 Injection", "exec": "A05:2025 Injection",
         "fi": "A05:2025 Injection", "upload": "A06:2025 Insecure Design"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--resultats", type=pathlib.Path, default=ICI / "resultats")
    args = ap.parse_args()

    meta = json.loads((args.resultats / "meta.json").read_text(encoding="utf-8"))
    alertes = [json.loads(l) for l in (args.resultats / "alertes.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    outils = [o for o in ("semgrep", "ia") if o in {a["outil"] for a in alertes} or o in meta]
    verdicts = {}
    fichier_verdicts = ICI / "verdicts.csv"
    if fichier_verdicts.exists():
        with fichier_verdicts.open(encoding="utf-8") as f:
            for v in csv.DictReader(f, delimiter=";"):
                verdicts[(v["outil"], v["unite"], v["cwe"])] = (v["verdict"].strip(), v.get("commentaire", "").strip())
    passages = {"semgrep": 1, "ia": meta.get("passages", 1)}

    par = collections.defaultdict(list)          # (outil, unite, passage) -> alertes
    for a in alertes:
        par[(a["outil"], a["unite"], a["passage"])].append(a)

    lignes, a_verifier = [], []
    stats = {o: collections.Counter() for o in outils}
    for nom in meta["unites"]:
        cat, niv = nom.rsplit("_", 1)
        vulnerable = niv != "impossible"
        ligne = {"categorie": NOMS[cat], "OWASP 2025": OWASP[cat], "niveau": niv, "faille attendue": "oui" if vulnerable else "non (témoin)"}
        for o in outils:
            n = passages[o]
            trouvees = fausses = hors = 0
            for p in range(1, n + 1):
                liste = par[(o, nom, p)]
                attendues = [a for a in liste if a["cwe"] in CWE_ATTENDUS[cat]]
                autres = [a for a in liste if a["cwe"] not in CWE_ATTENDUS[cat]]
                if vulnerable:
                    trouvees += bool(attendues)
                    hors += len(autres)
                    a_verifier += [dict(a, motif="hors catégorie") for a in autres]
                else:
                    fausses += len(liste)
                    a_verifier += [dict(a, motif="alerte sur code sûr") for a in liste]
            label = NOMS_OUTILS[o]
            if verdicts:
                vus = {verdicts.get((o, nom, a["cwe"]), ("", ""))[0] for p in range(1, n + 1) for a in par[(o, nom, p)]}
                if not vulnerable:
                    ajuste, txt = None, "—"
                elif trouvees == n or "attendue, mauvais CWE" in vus:
                    ajuste, txt = 1, "trouvée"
                elif "attendue, partielle" in vus:
                    ajuste, txt = 0.5, "partielle"
                else:
                    ajuste, txt = trouvees / n, "manquée" if trouvees == 0 else f"trouvée {trouvees}/{n}"
                ligne[f"{label} après vérif."] = txt
                if ajuste is not None:
                    stats[o]["ajustees"] += ajuste
                    stats[o]["partielles"] += ajuste == 0.5
            if vulnerable:
                ligne[label] = ("trouvée" if trouvees == n else "manquée" if trouvees == 0 else f"trouvée {trouvees}/{n}")
                ligne[f"{label} : hors catégorie"] = f"{round(hors / n, 1):g}"
                stats[o]["vulnerables"] += 1
                stats[o]["trouvees"] += trouvees / n
                stats[o]["stables"] += trouvees in (0, n)
            else:
                ligne[label] = f"{round(fausses / n, 1):g} fausse(s) alerte(s)" if fausses else "aucune alerte"
                stats[o]["temoins"] += 1
                stats[o]["temoins_alertes"] += fausses > 0
                stats[o]["fausses"] += fausses / n
        lignes.append(ligne)

    # --- colonnes dans un ordre fixe ; « — » pour les cases sans objet (témoins)
    colonnes = ["categorie", "OWASP 2025", "niveau", "faille attendue"] + [NOMS_OUTILS[o] for o in outils] \
               + ([f"{NOMS_OUTILS[o]} après vérif." for o in outils] if verdicts else []) \
               + [f"{NOMS_OUTILS[o]} : hors catégorie" for o in outils]
    lignes = [{c: l.get(c, "—") for c in colonnes} for l in lignes]

    # --- CSV
    with (args.resultats / "tableau_comparatif.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=colonnes, delimiter=";")
        w.writeheader(); w.writerows(lignes)
    # Une ligne par alerte distincte : la même alerte répétée sur plusieurs passages n'est à juger qu'une fois
    uniques = {}
    for a in a_verifier:
        cle = (a["motif"], a["outil"], a["unite"], a["ligne"], a["cwe"])
        if cle in uniques:
            if str(a["passage"]) not in uniques[cle]["passages"].split(","):
                uniques[cle]["passages"] += f",{a['passage']}"
        else:
            uniques[cle] = dict(a, passages=str(a["passage"]))
    a_verifier = sorted(uniques.values(), key=lambda a: (a["unite"], a["outil"], a["ligne"] or 0))
    for a in a_verifier:
        v, c = verdicts.get((a["outil"], a["unite"], a["cwe"]), ("", ""))
        a["verdict (à remplir)"], a["commentaire"] = v, c
    with (args.resultats / "a_verifier.csv").open("w", newline="", encoding="utf-8") as f:
        champs = ["motif", "outil", "passages", "unite", "ligne", "cwe", "titre", "gravite", "justification", "verdict (à remplir)", "commentaire"]
        w = csv.DictWriter(f, fieldnames=champs, delimiter=";", extrasaction="ignore")
        w.writeheader(); w.writerows(a_verifier)

    # --- Markdown
    md = ["# Tableau comparatif : Semgrep et IA locale sur DVWA", ""]
    if "ia" in meta:
        md.append(f"Modèle : {meta['ia']['modele']} (digest {meta['ia']['digest']}, Ollama {meta['ia']['ollama']}), "
                  f"température 0, {passages['ia']} passage(s) par unité.  ")
    if "semgrep" in meta:
        md.append(f"Semgrep {meta['semgrep']['version']}, règles PHP du dépôt semgrep-rules ({meta['semgrep']['regles_commit']}).  ")
    md += [f"DVWA : commit {meta['dvwa_commit']}. Consigne : empreinte {meta['consigne_sha256']}. Analyse du {meta['date']}.", ""]
    md.append("| " + " | ".join(colonnes) + " |")
    md.append("|" + "---|" * len(colonnes))
    for l in lignes:
        md.append("| " + " | ".join(str(l[c]) for c in colonnes) + " |")
    md += ["", "## Synthèse", ""]
    for o in outils:
        s = stats[o]
        txt = (f"- **{NOMS_OUTILS[o]}** : faille attendue trouvée sur {s['trouvees']:g} des {s['vulnerables']} unités vulnérables ; "
               f"alerte(s) sur {s['temoins_alertes']} des {s['temoins']} témoins sûrs ({s['fausses']:g} fausses alertes au total)")
        if verdicts:
            pleines = s["ajustees"] - 0.5 * s["partielles"]
            txt += (f" ; après vérification humaine : {pleines:g} trouvées"
                    + (f" et {s['partielles']} partielles" if s["partielles"] else "") + f" sur {s['vulnerables']}")
        if o == "ia" and passages["ia"] > 1:
            txt += f" ; résultat identique sur les {passages['ia']} passages pour {s['stables']} des {s['vulnerables']} unités vulnérables"
        md.append(txt + ".")
    qualifiees = sum(1 for a in a_verifier if a["verdict (à remplir)"])
    md += ["", f"{len(a_verifier)} alertes distinctes dans a_verifier.csv, dont {qualifiees} qualifiées à la main (verdicts.csv)."]
    (args.resultats / "tableau_comparatif.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
