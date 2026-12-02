# 🛡️ SOC Intelligent — Détection d'intrusions par Machine Learning

Laboratoire de **Security Operations Center** combinant détection par signatures, journalisation réseau et détection d'anomalies par apprentissage automatique, déployé sous VMware Workstation.

## 🎯 Objectif
Construire un mini-SOC capable de détecter des attaques réseau — y compris **inconnues** — en combinant un IDS classique (Suricata) et un modèle de Machine Learning entraîné sur le trafic normal.

## 🏗️ Architecture
- **WAN (NAT)** : accès Internet
- **LAN 192.168.10.0/24** : Kali Linux (attaquant, .10) + gestion du Sensor (.102)
- **DMZ 192.168.20.0/24** : Metasploitable2 (cible, .10) + capture du Sensor
- pfSense route et isole les segments, et envoie ses logs au Sensor via syslog.

| Machine | Rôle | OS |
|---------|------|----|
| pfSense | Pare-feu / routeur (WAN/LAN/DMZ) | pfSense 2.9 |
| Kali Linux | Simulation d'attaques | Kali |
| Metasploitable2 | Serveur vulnérable | Ubuntu 8.04 |
| Sensor | Sonde IDS/NSM + ML + supervision | Ubuntu Server 22.04 |

## 🧰 Technologies
- **pfSense** — segmentation réseau et pare-feu
- **Suricata 8** — détection d'intrusions par signatures (règles ET Open)
- **Zeek 9** — journalisation réseau enrichie (source des données ML)
- **scikit-learn (Isolation Forest)** — détection d'anomalies
- **rsyslog** — centralisation des logs
- **Python / pandas / matplotlib** — analyse et dashboard

## 🔬 Méthodologie
1. Segmentation réseau et validation du routage via pfSense (preuve par TTL=63).
2. Déploiement de Suricata + Zeek sur l'interface DMZ (mode promiscuous).
3. Simulation d'attaques depuis Kali : scan Nmap, exploitation du backdoor vsFTPd 2.3.4 (**CVE-2011-2523**), shell root.
4. Constitution d'un jeu de données étiqueté (normal vs attaque) depuis Zeek `conn.log`.
5. Entraînement d'un modèle **Isolation Forest** en *novelty detection* (apprentissage sur le trafic normal uniquement).
6. Centralisation des logs (pfSense + Suricata + Zeek) sur le Sensor.
7. Dashboard de supervision HTML.

## 📊 Résultats
| Métrique | Valeur |
|----------|--------|
| Détection des attaques | **98,7 %** |
| Faux positifs | **3,3 %** |
| Exactitude globale | **98,4 %** |

Le modèle détecte **98,7 % des attaques jamais vues à l'entraînement**, démontrant sa capacité à repérer des menaces inconnues.

## 📁 Structure du dépôt
- `scripts/` — soc_ml.py (modèle), soc_dashboard.py (dashboard)
- `resultats/` — dashboard HTML, graphiques, résultats CSV
- `config/` — configuration rsyslog
- `captures/` — captures d'écran

## 🚀 Utilisation
```bash
python3 scripts/soc_ml.py          # Détection ML
python3 scripts/soc_dashboard.py   # Génération du dashboard
```

## 👤 Auteur
**Hiba Jelloul** — Élève ingénieure en cybersécurité, EMSI Rabat
