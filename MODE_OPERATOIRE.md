# Mode Opératoire — Yousecop-Security-Center-Helper

## 1. Présentation générale

**Yousecop-Security-Center-Helper** est une application web autonome (100 % côté client, sans serveur backend requis) issue de **YouSecOps**, regroupant deux centres opérationnels critiques :

- **🚨 Incident Response Center** (Alertes, Playbooks, Timeline MTTD/MTTR, Forensics, Matrice de Risque & Extracteur IOC, Templates de communication)
- **☁️ Cloud Security Center** (Durcissement AWS / Azure / GCP / Hybrid et matrice comparative multi-cloud)

L'interface adopte un thème sombre **ELIUS Dark-Neon** (`#04060a` / `#070b11` avec bordures cyan lumineuses) et intègre une **synchronisation automatique chaque seconde** sans aucune intervention utilisateur.

---

## 2. Démarrage rapide

### Option A — Serveur HTTP local (recommandé)
```powershell
git clone https://github.com/Y0C3F/Yousecop-Security-Center-Helper.git
cd Yousecop-Security-Center-Helper
python -m http.server 8767 --bind 127.0.0.1
```
Ouvrir ensuite : **http://127.0.0.1:8767**

### Option B — Ouverture directe
Double-cliquer sur `index.html` pour exécuter l'application directement dans le navigateur.

---

## 3. Fonctionnement global : Live Sync (1s) & Clear Filters

- **LIVE SYNC (1s) — synchronisation automatique chaque seconde** : toutes les secondes (`1000 ms`), sans aucune action utilisateur, le moteur met à jour l'horloge `#sc-clock`, le compteur `#sc-tick`, et alterne entre :
  1. **Télémétrie Advisory (`[ADVISORY]`)** : nouveaux avis simulés issus de `CISA`, `HivePro`, `Ermes` et `Cofense` injectés dans la vue Overview et Alerts.
  2. **Télémétrie Cloud (`[CLOUD]`)** : vérification continue de posture `AWS`, `Azure`, `GCP` et `Hybrid`.
  3. **Pulsation SOC-IR (`[SOC-IR]`)** : battement temps réel des 6 domaines du radar de couverture.
- **Filtre source global (`All Sources`)** : restreint instantanément les alertes à `CISA`, `HivePro`, `Ermes` ou `Cofense`.
- **Bouton `Clear Filters`** : disponible dans la barre supérieure et dans chaque module filtrable (`Alerts`, `Playbooks`, `Compare Clouds`) pour réinitialiser instantanément les filtres.

---

## 4. Guide pas-à-pas des 9 modules

### 4.1 Overview (Security Operations Intelligence Layer)
Vue de commandement centralisée :
- **Playbook Coverage Radar** : couverture hexagonale sur 6 axes calculée à partir des 22 playbooks.
- **Incident Risk Score (30d)** & Sparkline : score synthétique borné et tendance.
- **Alerts Over Time** : évolution temporelle avec badge cyan indiquant le dernier point mesuré.
- **Key Insights** & **At-Risk Sources** : synthèse des signaux prioritaires et accès rapide aux alertes.
- **Playbook Severity Score**, **Cloud Quick Wins** & **Playbook Complexity Correlation** (corrélation de Pearson `r`).

### 4.2 Alerts & Advisories
1. Filtrer par fenêtre temporelle (`24h`, `7d`, `30d`, `90d`, `all`), sévérité (`Critical`, `High`) ou mot-clé / CVE.
2. Cliquer sur **Clear Filters** pour réinitialiser les filtres.
3. Cliquer sur **Export CSV** pour télécharger la liste filtrée au format `.csv`.

### 4.3 Playbooks (22 procédures IR)
1. Rechercher un scénario (`ransomware`, `phishing`, `cloud`, etc.) ou filtrer par sévérité.
2. Cliquer sur **▶ Open** pour afficher les étapes et copier la checklist en un clic.

### 4.4 Timeline Builder (MTTD / MTTR)
1. Renseigner l'horodatage, la phase (`Initial Access`, `Detection`, `Containment`, `Eradication`, `Recovery`, `Communication`) et la description.
2. Cliquer sur **+ Add Event**.
3. Les indicateurs **MTTD** (*Initial Access → Detection*) et **MTTR** (*Detection → Containment*) se calculent automatiquement.
4. Utiliser **Export JSON** pour archiver la chronologie ou **Clear Timeline** pour repartir de zéro.

### 4.5 Forensics
1. Sélectionner l'un des 7 domaines (`Windows`, `Linux`, `macOS`, `Cloud`, `Network`, `Memory`, `Malware`).
2. Copier les commandes d'investigation DFIR directement dans votre terminal d'analyse.

### 4.6 Risk & IOC
- **Matrice 5×5** : cliquer sur une cellule (`Likelihood × Impact`) pour obtenir le score et le niveau de risque (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **IOC Extractor** : coller un log ou un email brut, puis cliquer sur **Extract IOCs** pour extraire automatiquement IPv4, domaines, URLs, emails, MD5, SHA-1, SHA-256 et CVE.

### 4.7 IR Templates (20 modèles)
1. Choisir un modèle de communication dans la liste déroulante.
2. Compléter les champs dynamiques (organisation, incident ID, contact, horaire).
3. Cliquer sur **Copy** pour copier le message prêt à l'envoi.

### 4.8 Cloud Hardening
1. Choisir le fournisseur (`AWS`, `Azure`, `GCP`, `Hybrid`).
2. Consulter les **Architecture Security Lenses**, filtrer les **Quick Wins** par impact (`Critical`, `High`) avec commandes CLI associées, puis vérifier les **Deep Security Checks**.

### 4.9 Compare Clouds
1. Basculer entre les 4 matrices : `Service Mapping`, `Security & Governance`, `Compute Security`, `Storage Security`.
2. Filtrer par catégorie ou mot-clé et réinitialiser via **Clear Filters**.
