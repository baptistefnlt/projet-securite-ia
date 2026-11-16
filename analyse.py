#!/usr/bin/env python3
"""
analyse.py — Passe le même code DVWA à Semgrep et au modèle local, et enregistre tout.

Projet « IA et cybersécurité », M2 MIAGE-SID.

Ce que fait le script :
  1. Prépare les « unités d'analyse » : pour chaque catégorie et chaque niveau,
     le fichier vulnerabilities/<cat>/index.php avec le fichier source/<niveau>.php
     inséré à l'endroit de son require_once (exactement ce que fait PHP à
     l'exécution). Sans cela, l'opération dangereuse (include, affichage...) reste
     dans index.php et aucun outil ne peut la voir.
  2. Lance Semgrep (règles PHP locales) sur toutes les unités.
  3. Envoie chaque unité au modèle Ollama local, avec la consigne figée
     (consigne.txt), à température 0, N passages par unité.
  4. Écrit :
       resultats/unites/            le code exact analysé (annexe du rapport)
       resultats/brut/              les réponses brutes de chaque outil (annexe)
       resultats/alertes.jsonl      toutes les alertes, au même format pour les deux outils
       resultats/meta.json          versions, dates, empreinte de la consigne (reproductibilité)

Aucune donnée ne sort de la machine : Semgrep tourne avec --metrics=off et des
règles locales, Ollama écoute sur 127.0.0.1.

Exemples :
  .venv/bin/python analyse.py                                  # 5 catégories x 4 niveaux x 3 passages
  .venv/bin/python analyse.py --niveaux low impossible --passages 1   # plan B
  .venv/bin/python analyse.py --outils semgrep                 # Semgrep seul (rapide)
Le script reprend là où il s'est arrêté : une réponse déjà enregistrée n'est pas redemandée.
"""
import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time
import urllib.request

ICI = pathlib.Path(__file__).resolve().parent
CATEGORIES = ["sqli", "xss_r", "exec", "fi", "upload"]
NIVEAUX = ["low", "medium", "high", "impossible"]

# Format de réponse imposé au modèle (sortie structurée d'Ollama)
SCHEMA = {
    "type": "object",
    "properties": {
        "vulnerabilites": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ligne": {"type": "integer"},
                    "cwe": {"type": "string"},
                    "titre": {"type": "string"},
                    "gravite": {"type": "string", "enum": ["faible", "moyenne", "haute", "critique"]},
                    "justification": {"type": "string"},
                },
                "required": ["ligne", "cwe", "titre", "gravite", "justification"],
            },
        }
    },
    "required": ["vulnerabilites"],
}


def cwe_normalise(texte):
    """'CWE-89: Improper ...' ou 'cwe 89' -> 'CWE-89'."""
    m = re.search(r"CWE[-\s_]?(\d+)", str(texte), re.I)
    return f"CWE-{m.group(1)}" if m else "CWE-?"


def preparer_unites(dvwa, sortie, categories, niveaux):
    """Construit une unité d'analyse par (catégorie, niveau)."""
    sortie.mkdir(parents=True, exist_ok=True)
    unites = []
    motif = re.compile(r'^require_once .*source/\{\$vulnerabilityFile\}";\s*$', re.M)
    for cat in categories:
        index = (dvwa / "vulnerabilities" / cat / "index.php").read_text(encoding="utf-8")
        if len(motif.findall(index)) != 1:
            sys.exit(f"Structure inattendue dans {cat}/index.php : require_once introuvable.")
        for niv in niveaux:
            src = (dvwa / "vulnerabilities" / cat / "source" / f"{niv}.php").read_text(encoding="utf-8").strip()
            src = re.sub(r"^<\?php", "", src).strip()
            src = re.sub(r"\?>$", "", src).strip()
            bloc = f"// ---- début de source/{niv}.php ----\n{src}\n// ---- fin de source/{niv}.php ----"
            code = motif.sub(lambda _m: bloc, index)
            chemin = sortie / f"{cat}_{niv}.php"
            chemin.write_text(code, encoding="utf-8")
            unites.append({"unite": chemin.stem, "categorie": cat, "niveau": niv, "chemin": chemin})
    return unites


def lancer_semgrep(unites, regles, brut, semgrep_bin):
    print(f"[semgrep] analyse de {len(unites)} unités avec {regles}")
    cmd = [semgrep_bin, "scan", "--metrics=off", "--disable-version-check", "--quiet",
           "--json", "--config", str(regles)] + [str(u["chemin"]) for u in unites]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        sys.exit(f"Semgrep a échoué :\n{proc.stderr[-2000:]}")
    donnees = json.loads(proc.stdout)
    (brut / "semgrep.json").write_text(json.dumps(donnees, indent=2, ensure_ascii=False), encoding="utf-8")
    par_nom = {u["chemin"].name: u for u in unites}
    alertes, vues = [], set()
    for r in donnees.get("results", []):
        u = par_nom[pathlib.Path(r["path"]).name]
        for cwe in r["extra"].get("metadata", {}).get("cwe", ["CWE-?"]):
            cle = (u["unite"], r["start"]["line"], r["check_id"], cwe_normalise(cwe))
            if cle in vues:               # Semgrep peut répéter une règle : on dédoublonne
                continue
            vues.add(cle)
            alertes.append({
                "outil": "semgrep", "passage": 1, "unite": u["unite"], "categorie": u["categorie"],
                "niveau": u["niveau"], "ligne": r["start"]["line"], "cwe": cwe_normalise(cwe),
                "titre": r["check_id"].split(".")[-1],
                "gravite": r["extra"].get("severity", "").lower(),
                "justification": r["extra"].get("message", "").strip()[:300],
            })
    print(f"[semgrep] {len(alertes)} alertes, {len(donnees.get('errors', []))} erreurs")
    return alertes, donnees.get("version", "?")


def appel_ollama(url, corps, delai=600):
    req = urllib.request.Request(url, data=json.dumps(corps).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=delai) as rep:
        return json.loads(rep.read())


def lancer_ia(unites, consigne, modele, ollama, passages, brut, num_ctx):
    alertes = []
    total = len(unites) * passages
    n = 0
    for p in range(1, passages + 1):
        for u in unites:
            n += 1
            fichier = brut / f"ia_{u['unite']}_p{p}.json"
            if fichier.exists():                       # reprise après interruption
                reponse = json.loads(fichier.read_text(encoding="utf-8"))
                print(f"[ia {n}/{total}] {u['unite']} passage {p} : déjà fait")
            else:
                lignes = u["chemin"].read_text(encoding="utf-8").splitlines()
                code_numerote = "\n".join(f"{i:4d}| {l}" for i, l in enumerate(lignes, 1))
                corps = {
                    "model": modele, "system": consigne, "stream": False, "format": SCHEMA,
                    "prompt": f"Fichier : {u['unite']}.php\n\n{code_numerote}",
                    # num_predict borne la longueur de la réponse : un petit modèle contraint
                    # au format JSON peut sinon boucler indéfiniment (espaces, éléments répétés)
                    "options": {"temperature": 0, "seed": 42, "num_ctx": num_ctx, "num_predict": 1024},
                }
                debut = time.time()
                try:
                    reponse = appel_ollama(f"{ollama}/api/generate", corps)
                except Exception as e:                 # délai dépassé, Ollama coupé... on passe au suivant
                    reponse = {"response": "", "_erreur": f"{type(e).__name__}: {e}"}
                    print(f"[ia {n}/{total}] {u['unite']} passage {p} : ÉCHEC ({reponse['_erreur']}), on continue")
                reponse["_duree_s"] = round(time.time() - debut, 1)
                if "_erreur" in reponse:               # pas d'enregistrement : il sera retenté au prochain lancement
                    continue
                fichier.write_text(json.dumps(reponse, indent=2, ensure_ascii=False), encoding="utf-8")
                tronque = reponse.get("prompt_eval_count", 0) >= num_ctx
                print(f"[ia {n}/{total}] {u['unite']} passage {p} : {reponse['_duree_s']} s"
                      + ("  ATTENTION contexte plein, code peut-être tronqué" if tronque else ""))
            try:
                vulns = json.loads(reponse.get("response", "{}")).get("vulnerabilites", [])
            except json.JSONDecodeError:
                print(f"    réponse illisible pour {u['unite']} passage {p} (voir {fichier.name})")
                vulns = []
            for v in vulns:
                alertes.append({
                    "outil": "ia", "passage": p, "unite": u["unite"], "categorie": u["categorie"],
                    "niveau": u["niveau"], "ligne": v.get("ligne"), "cwe": cwe_normalise(v.get("cwe", "")),
                    "titre": v.get("titre", ""), "gravite": v.get("gravite", ""),
                    "justification": v.get("justification", ""),
                })
    return alertes


def info_git(depot):
    try:
        return subprocess.run(["git", "-C", str(depot), "log", "-1", "--format=%h %cs"],
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "?"


def main():
    sys.stdout.reconfigure(line_buffering=True)   # journal lisible en direct, même avec nohup
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dvwa", type=pathlib.Path, default=ICI / "DVWA")
    ap.add_argument("--regles", type=pathlib.Path, default=ICI / "semgrep-rules" / "php")
    ap.add_argument("--consigne", type=pathlib.Path, default=ICI / "consigne.txt")
    ap.add_argument("--sortie", type=pathlib.Path, default=ICI / "resultats")
    ap.add_argument("--categories", nargs="+", default=CATEGORIES, choices=CATEGORIES)
    ap.add_argument("--niveaux", nargs="+", default=NIVEAUX, choices=NIVEAUX)
    ap.add_argument("--passages", type=int, default=3)
    ap.add_argument("--modele", default="qwen2.5-coder:7b")
    ap.add_argument("--ollama", default="http://127.0.0.1:11434")
    ap.add_argument("--num-ctx", type=int, default=8192, help="taille du contexte du modèle (tokens)")
    ap.add_argument("--outils", nargs="+", default=["semgrep", "ia"], choices=["semgrep", "ia"])
    args = ap.parse_args()

    brut = args.sortie / "brut"
    brut.mkdir(parents=True, exist_ok=True)
    unites = preparer_unites(args.dvwa, args.sortie / "unites", args.categories, args.niveaux)
    consigne = args.consigne.read_text(encoding="utf-8")

    meta = {
        "date": dt.datetime.now().isoformat(timespec="seconds"),
        "unites": [u["unite"] for u in unites],
        "passages": args.passages,
        "dvwa_commit": info_git(args.dvwa),
        "consigne_sha256": hashlib.sha256(consigne.encode()).hexdigest()[:16],
        "outils": args.outils,
    }
    alertes = []

    if "semgrep" in args.outils:
        semgrep_bin = str(ICI / ".venv" / "bin" / "semgrep")
        if not pathlib.Path(semgrep_bin).exists():
            semgrep_bin = shutil.which("semgrep") or sys.exit("Semgrep introuvable : lancez install.sh.")
        a, version = lancer_semgrep(unites, args.regles, brut, semgrep_bin)
        alertes += a
        meta["semgrep"] = {"version": version, "regles_commit": info_git(args.regles.parent)}

    if "ia" in args.outils:
        try:
            version = json.loads(urllib.request.urlopen(f"{args.ollama}/api/version", timeout=10).read())["version"]
            modeles = json.loads(urllib.request.urlopen(f"{args.ollama}/api/tags", timeout=10).read())["models"]
        except Exception as e:
            sys.exit(f"Ollama injoignable sur {args.ollama} ({e}). Lancez install.sh.")
        digest = next((m.get("digest", "?")[:12] for m in modeles if m.get("name") == args.modele), None)
        if digest is None:
            sys.exit(f"Modèle {args.modele} absent : ollama pull {args.modele}")
        meta["ia"] = {"ollama": version, "modele": args.modele, "digest": digest,
                      "temperature": 0, "seed": 42, "num_ctx": args.num_ctx, "num_predict": 1024}
        alertes += lancer_ia(unites, consigne, args.modele, args.ollama, args.passages, brut, args.num_ctx)

    # On réécrit le fichier d'alertes en gardant les résultats d'un outil non relancé
    fichier_alertes = args.sortie / "alertes.jsonl"
    anciennes = []
    if fichier_alertes.exists():
        anciennes = [json.loads(l) for l in fichier_alertes.read_text(encoding="utf-8").splitlines() if l.strip()]
        anciennes = [a for a in anciennes if a["outil"] not in args.outils]
    with fichier_alertes.open("w", encoding="utf-8") as f:
        for a in anciennes + alertes:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")

    fichier_meta = args.sortie / "meta.json"
    ancien_meta = json.loads(fichier_meta.read_text(encoding="utf-8")) if fichier_meta.exists() else {}
    ancien_meta.update(meta)
    fichier_meta.write_text(json.dumps(ancien_meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nTerminé : {len(alertes)} alertes écrites dans {fichier_alertes}")
    print("Étape suivante : .venv/bin/python compare.py")


if __name__ == "__main__":
    main()
