#!/usr/bin/env python3
"""Génère un LDIF de démonstration pour l'annuaire (entreprise fictive).

Le fichier produit se charge avec `ldap_scim_server import-ldif` (voir
scripts/demo-seed.sh). Tout est déterministe pour une graine donnée :
deux exécutions avec les mêmes options donnent le même fichier.

Contenu :
  - des utilisateurs `inetOrgPerson` (prénom.nom), avec département,
    matricule, mail, manager (organigramme à 4 niveaux), mot de passe
    `{SSHA}` commun (re-haché en argon2id au premier bind) et ~3 % de
    comptes verrouillés ;
  - des groupes `groupOfNames` : tout le personnel, départements, sites,
    managers, équipes, accès applicatifs, projets, listes de diffusion,
    comités. Les groupes vides ne sont pas émis (l'objectClass exige un
    membre).

Usage : python3 scripts/demo_ldif.py --users 5000 --groups 5000 -o demo.ldif
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import random
import sys
import unicodedata

PRENOMS = """Adam Adèle Adrien Agathe Alexandre Alice Aline Amandine Ambre Amélie
Anaïs André Anne Antoine Arnaud Arthur Aurélie Axel Baptiste Bastien Béatrice
Benjamin Benoît Bernard Camille Capucine Carole Caroline Cédric Céline Charles
Charlotte Chloé Christian Christine Claire Clara Claude Clément Colette Constance
Corentin Damien Daniel David Delphine Denis Diane Dominique Dylan Éléonore Élise
Élodie Emma Emmanuel Enzo Éric Estelle Étienne Eva Fabien Fabienne Florence
Florian François Françoise Frédéric Gabriel Gaël Gaëlle Geneviève Georges Gérard
Guillaume Hélène Henri Hugo Inès Irène Isabelle Jacques Jade Jean Jeanne Jérôme
Joël Jonathan Joseph Julie Julien Juliette Justine Karim Kevin Laetitia Laura
Laurent Léa Léna Léo Léon Lina Louis Louise Luc Lucas Lucie Madeleine Manon Marc
Margaux Marie Marine Martin Mathieu Mathilde Maxime Mélanie Michel Mickaël Nadia
Nathalie Nicolas Noah Noémie Océane Olivier Pascal Patrick Paul Pauline Philippe
Pierre Quentin Raphaël Rémi Romain Rose Sabrina Samuel Sandrine Sarah Sébastien
Simon Sophie Stéphane Sylvie Thomas Théo Thibault Valentin Valérie Victor
Vincent Virginie Xavier Yann Yasmine Yves Zoé""".split()

NOMS = """Martin Bernard Thomas Petit Robert Richard Durand Dubois Moreau Laurent
Simon Michel Lefèvre Leroy Roux David Bertrand Morel Fournier Girard Bonnet
Dupont Lambert Fontaine Rousseau Vincent Muller Lefebvre Faure André Mercier
Blanc Guérin Boyer Garnier Chevalier François Legrand Gauthier Garcia Perrin
Robin Clément Morin Nicolas Henry Roussel Mathieu Gautier Masson Marchand Duval
Denis Dumont Marie Lemaire Noël Meyer Dufour Meunier Brun Blanchard Giraud Joly
Rivière Lucas Brunet Gaillard Barbier Arnaud Martinez Gérard Roche Renard Schmitt
Roy Leroux Colin Vidal Caron Picard Roger Fabre Aubert Lemoine Renaud Dumas
Lacroix Olivier Philippe Bourgeois Pierre Benoît Rey Leclerc Payet Rolland
Leclercq Guillaume Lecomte Lopez Jean Dupuy Guillot Hubert Berger Carpentier
Sanchez Dupuis Moulin Louis Deschamps Huet Vasseur Perez Boucher Fleury Royer
Klein Jacquet Adam Paris Poirier Marty Aubry Guyot Carré Charles Renault Charpentier
Ménard Maillard Baron Bertin Bailly Hervé Schneider Fernandez Le Gall Collet
Léger Bouvier Julien Prévost Millet Perrot Daniel Le Roux Cousin Germain Breton
Besson Langlois Rémy Le Goff Pelletier Lévêque Perrier Leblanc Barré Lebrun
Marchal Weber Mallet Hamon Boulanger Jacob Monnier Michaud Rodriguez Guichard
Gillet Étienne Grondin Poulain Tessier Chevallier Collin Chauvin Da Silva Bouchet
Gay Lemaître Bénard Maréchal Humbert Reynaud Antoine Hoarau Perret Barthélemy
Cordier Pichon Lejeune Gilbert Lamy Delaunay Pasquier Carlier Laporte""".split()

# (nom affiché, slug, poids dans l'effectif, applications du métier)
DEPARTEMENTS = [
    ("Direction Générale", "direction", 1, ["intranet", "office365", "pilotage"]),
    ("Ingénierie", "ingenierie", 22, ["gitlab", "jira", "confluence", "grafana",
                                      "kubernetes", "sentry", "vault", "jenkins"]),
    ("Produit", "produit", 6, ["jira", "confluence", "figma", "amplitude"]),
    ("Ventes", "ventes", 14, ["salesforce", "hubspot", "docusign", "gong"]),
    ("Marketing", "marketing", 7, ["hubspot", "figma", "wordpress", "amplitude"]),
    ("Support Client", "support", 12, ["zendesk", "jira", "confluence", "statuspage"]),
    ("Finance", "finance", 5, ["sap", "qonto", "pennylane", "tableau"]),
    ("Ressources Humaines", "rh", 4, ["workday", "lucca", "docusign"]),
    ("Juridique", "juridique", 2, ["docusign", "sharepoint"]),
    ("Informatique Interne", "dsi", 6, ["vault", "grafana", "kubernetes", "glpi",
                                        "jamf", "intune"]),
    ("Opérations", "operations", 10, ["sap", "tableau", "servicenow"]),
    ("Achats", "achats", 3, ["sap", "coupa"]),
    ("Recherche", "recherche", 8, ["gitlab", "jupyterhub", "confluence", "slurm"]),
]
TRANSVERSES = ["intranet", "office365", "slack", "vpn", "wifi-corp", "badge"]

SITES = [("Paris", 40), ("Lyon", 15), ("Nantes", 10), ("Bordeaux", 8),
         ("Lille", 8), ("Toulouse", 9), ("Montréal", 6), ("Bruxelles", 4)]

ROLES_APP = [("utilisateurs", None), ("admins", (2, 8)), ("lecteurs", (10, 120))]

CODENAMES = """aurore boreal cobalt delta eclipse falcon granit helios iris jade
kairos lumen mistral nebula onyx orion pegase quartz radian saphir sirius tempo
umbra vega zephyr alto basalte cirrus dune ether fjord gemme halo indigo jasper
krypton lotus magma nova opale prisme quasar rubis sequoia titan ultra vortex
wapiti xenon yuzu zenith ambre balsa cedre dahlia ebene figue galet hevea ilex
jonc kiwi lilas mimosa noyer olivier pavot quetsche ronce saule tilleul""".split()

THEMES_LISTES = """actualites afterwork annonces architecture astreinte
benevolat bien-etre cafe-tech climat club-lecture club-running communication
conformite cybersecurite data design diversite donnees-perso ecologie entraide
evenements formation handicap innovation intelligence-artificielle jeux
mentorat mobilite musique nouveaux-arrivants open-source parentalite photo
qualite recrutement rgpd securite sport teletravail velo veille""".split()

COMITES = """cse comite-direction comite-securite comite-architecture
comite-produit comite-investissement comite-ethique comite-carrieres
comite-achats comite-qualite comite-rse comite-innovation""".split()


def ascii_slug(text: str) -> str:
    """`Éléonore Le Gall` -> `eleonore-le-gall` (pour uid, mail, cn de groupe)."""
    decomposed = unicodedata.normalize("NFKD", text)
    plain = "".join(c for c in decomposed if not unicodedata.combining(c))
    out = []
    for c in plain.lower():
        out.append(c if c.isalnum() else "-")
    return "-".join(part for part in "".join(out).split("-") if part)


def ldif_line(name: str, value: str) -> str:
    """Une ligne `nom: valeur`, en base64 si la valeur n'est pas « sûre » (RFC 2849)."""
    safe = (
        value.isascii()
        and value == value.strip()
        and not value.startswith((":", "<"))
        and all(32 <= ord(c) < 127 for c in value)
    )
    if safe:
        return f"{name}: {value}"
    return f"{name}:: {base64.b64encode(value.encode()).decode()}"


def ssha(password: str, rng: random.Random) -> str:
    salt = rng.randbytes(8)
    digest = hashlib.sha1(password.encode() + salt).digest()
    return "{SSHA}" + base64.b64encode(digest + salt).decode()


def weighted_split(total: int, weights: list[int]) -> list[int]:
    """Répartit `total` selon `weights`, au moins 1 par case, somme exacte."""
    s = sum(weights)
    sizes = [max(1, total * w // s) for w in weights]
    i = 0
    while sum(sizes) < total:
        sizes[i % len(sizes)] += 1
        i += 1
    while sum(sizes) > total:
        j = max(range(len(sizes)), key=lambda k: sizes[k])
        sizes[j] -= 1
    return sizes


class Demo:
    def __init__(self, args: argparse.Namespace):
        self.rng = random.Random(args.seed)
        self.base = args.base_dn
        self.domain = args.mail_domain
        self.people = f"ou=people,{self.base}"
        self.groups_ou = f"ou=groups,{self.base}"
        self.password = args.password
        self.locked_ratio = args.locked_ratio
        self.users: list[dict] = []
        self.groups: dict[str, list[str]] = {}  # cn -> liste d'uid (ordre stable)
        # Noms réservés : le jeu de démonstration des migrations.
        self.taken_uids = {"alice", "bob", "carol"}
        self.taken_groups = {"engineering", "sales"}

    # ---- utilisateurs -------------------------------------------------

    def new_user(self, dept: tuple, site: str) -> dict:
        while True:
            given = self.rng.choice(PRENOMS)
            family = self.rng.choice(NOMS).replace("_", " ")
            base_uid = f"{ascii_slug(given)}.{ascii_slug(family)}".replace("-", "")
            uid = base_uid
            n = 2
            while uid in self.taken_uids:
                uid = f"{base_uid}{n}"
                n += 1
            if n <= 9:  # au-delà, on retire un autre nom plutôt que « jean.martin14 »
                break
        self.taken_uids.add(uid)
        user = {
            "uid": uid,
            "given": given,
            "family": family,
            "cn": f"{given} {family}",
            "mail": f"{uid}@{self.domain}",
            "employee": f"E{len(self.users) + 1:05d}",
            "dept": dept,
            "site": site,
            "manager": None,
            "locked": False,
            "is_manager": False,
        }
        self.users.append(user)
        return user

    def build_users(self, total: int) -> list[list[dict]]:
        """Organigramme : PDG -> directeurs -> managers -> collaborateurs.

        Rend la liste des équipes (un manager et ses collaborateurs directs).
        """
        sites = [s for s, _ in SITES]
        site_weights = [w for _, w in SITES]
        pick_site = lambda: self.rng.choices(sites, site_weights)[0]  # noqa: E731

        direction = DEPARTEMENTS[0]
        ceo = self.new_user(direction, "Paris")
        ceo["is_manager"] = True
        sizes = weighted_split(total - 1, [d[2] for d in DEPARTEMENTS])
        teams: list[list[dict]] = []
        for dept, size in zip(DEPARTEMENTS, sizes):
            head = self.new_user(dept, "Paris")
            head["manager"] = ceo
            head["is_manager"] = True
            remaining = size - 1
            if dept is direction:
                # Comité de direction : rattaché directement au PDG.
                staff = [self.new_user(dept, "Paris") for _ in range(remaining)]
                for u in staff:
                    u["manager"] = ceo
                teams.append([ceo, head, *staff])
                continue
            # Managers intermédiaires (1 pour ~9 personnes), puis équipes.
            n_managers = max(1, remaining // 9) if remaining > 3 else 0
            managers = []
            for _ in range(n_managers):
                m = self.new_user(dept, pick_site())
                m["manager"] = head
                m["is_manager"] = True
                managers.append(m)
            remaining -= n_managers
            members: dict[int, list[dict]] = {id(m): [] for m in managers}
            for _ in range(remaining):
                if managers:
                    boss = self.rng.choice(managers)
                    u = self.new_user(dept, boss["site"] if self.rng.random() < 0.8
                                      else pick_site())
                    u["manager"] = boss
                    members[id(boss)].append(u)
                else:
                    u = self.new_user(dept, pick_site())
                    u["manager"] = head
            teams.append([head, *managers])
            teams.extend([m, *members[id(m)]] for m in managers)

        # Quelques comptes verrouillés (départs, suspensions), jamais un manager.
        for u in self.users:
            if not u["is_manager"] and self.rng.random() < self.locked_ratio:
                u["locked"] = True
        return teams

    # ---- groupes ------------------------------------------------------

    def add_group(self, cn: str, members) -> bool:
        uids = sorted({u["uid"] for u in members})
        if not uids or cn in self.groups or cn in self.taken_groups:
            return False
        self.groups[cn] = uids
        return True

    def sample(self, pool: list[dict], k: int) -> list[dict]:
        return self.rng.sample(pool, min(k, len(pool)))

    def build_groups(self, teams: list[list[dict]], target: int) -> None:
        users = self.users
        by_dept: dict[str, list[dict]] = {}
        for u in users:
            by_dept.setdefault(u["dept"][1], []).append(u)
        by_site: dict[str, list[dict]] = {}
        for u in users:
            by_site.setdefault(u["site"], []).append(u)

        # 1. Structure : tout le personnel, départements, sites, managers.
        self.add_group("tous-les-salaries", [u for u in users if not u["locked"]])
        self.add_group("comptes-desactives", [u for u in users if u["locked"]])
        self.add_group("managers", [u for u in users if u["is_manager"]])
        for _, slug, _, _ in DEPARTEMENTS:
            self.add_group(f"dept-{slug}", by_dept.get(slug, []))
        for site, _ in SITES:
            self.add_group(f"site-{ascii_slug(site)}", by_site.get(site, []))

        # 2. Équipes (manager + collaborateurs directs).
        counters: dict[str, int] = {}
        for team in teams:
            slug = team[0]["dept"][1]
            counters[slug] = counters.get(slug, 0) + 1
            self.add_group(f"equipe-{slug}-{counters[slug]:03d}", team)

        # 3. Accès applicatifs : utilisateurs / admins / lecteurs.
        apps: dict[str, list[dict]] = {a: [] for a in TRANSVERSES}
        for _, slug, _, dept_apps in DEPARTEMENTS:
            for a in dept_apps:
                apps.setdefault(a, []).extend(by_dept.get(slug, []))
        active = [u for u in users if not u["locked"]]
        dsi = by_dept.get("dsi", []) or users
        for app in sorted(apps):
            pool = apps[app] or active
            if app in TRANSVERSES:
                main = active
            else:
                main = [u for u in pool if self.rng.random() < 0.85]
            for role, bounds in ROLES_APP:
                if bounds is None:
                    members = main
                elif role == "admins":
                    members = self.sample(dsi + pool[:20], self.rng.randint(*bounds))
                else:
                    members = self.sample(active, self.rng.randint(*bounds))
                self.add_group(f"app-{app}-{role}", members)

        # 4. Comités et listes de diffusion.
        managers = [u for u in users if u["is_manager"]]
        for c in COMITES:
            self.add_group(c, self.sample(managers + active[:50], self.rng.randint(6, 25)))
        for theme in THEMES_LISTES:
            self.add_group(f"liste-{theme}", self.sample(active, self.rng.randint(15, 600)))

        # 5. Projets, puis groupes de travail, jusqu'à la cible.
        dept_slugs = [d[1] for d in DEPARTEMENTS[1:]]
        n = 0
        while len(self.groups) < target:
            n += 1
            code = CODENAMES[n % len(CODENAMES)]
            wave = n // len(CODENAMES) + 1
            if self.rng.random() < 0.75:
                cn = f"projet-{code}-{wave:03d}"
                depts = self.rng.sample(dept_slugs, self.rng.randint(1, 3))
                pool = [u for d in depts for u in by_dept.get(d, []) if not u["locked"]]
                size = self.rng.choice([3, 4, 5, 6, 8, 10, 12, 15, 20, 30])
            else:
                theme = self.rng.choice(THEMES_LISTES)
                cn = f"gt-{theme}-{code}-{wave:03d}"
                pool = active
                size = self.rng.randint(4, 40)
            self.add_group(cn, self.sample(pool, size))

    # ---- sortie -------------------------------------------------------

    def user_dn(self, uid: str) -> str:
        return f"uid={uid},{self.people}"

    def write(self, out) -> None:
        w = out.write
        w(f"# LDIF de démonstration ldap_scim : {len(self.users)} utilisateurs, "
          f"{len(self.groups)} groupes.\n# Généré par scripts/demo_ldif.py.\n\n")
        for u in self.users:
            lines = [
                f"dn: {self.user_dn(u['uid'])}",
                "objectClass: inetOrgPerson",
                f"uid: {u['uid']}",
                ldif_line("cn", u["cn"]),
                ldif_line("sn", u["family"]),
                ldif_line("givenName", u["given"]),
                ldif_line("displayName", u["cn"]),
                f"mail: {u['mail']}",
                f"employeeNumber: {u['employee']}",
                ldif_line("departmentNumber", u["dept"][0]),
                f"userPassword: {ssha(self.password, self.rng)}",
            ]
            if u["manager"] is not None:
                lines.append(f"manager: {self.user_dn(u['manager']['uid'])}")
            if u["locked"]:
                lines.append("pwdAccountLockedTime: 000001010000Z")
            w("\n".join(lines) + "\n\n")
        for cn, uids in self.groups.items():
            lines = [f"dn: cn={cn},{self.groups_ou}", "objectClass: groupOfNames",
                     f"cn: {cn}"]
            lines.extend(f"member: {self.user_dn(uid)}" for uid in uids)
            w("\n".join(lines) + "\n\n")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--users", type=int, default=5000)
    p.add_argument("--groups", type=int, default=5000)
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--password", default="Demo-2026!",
                   help="mot de passe commun à tous les comptes")
    p.add_argument("--locked-ratio", type=float, default=0.03)
    p.add_argument("--base-dn", default="dc=example,dc=org")
    p.add_argument("--mail-domain", default="example.org")
    p.add_argument("-o", "--output", default="-")
    args = p.parse_args()
    if args.users < 20:
        p.error("--users : au moins 20 (un département par case)")

    demo = Demo(args)
    teams = demo.build_users(args.users)
    demo.build_groups(teams, args.groups)
    if args.output == "-":
        demo.write(sys.stdout)
    else:
        with open(args.output, "w", encoding="utf-8") as f:
            demo.write(f)
    members = sum(len(v) for v in demo.groups.values())
    print(f"{len(demo.users)} utilisateurs ({sum(u['locked'] for u in demo.users)} "
          f"verrouillés), {len(demo.groups)} groupes, {members} appartenances.",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
