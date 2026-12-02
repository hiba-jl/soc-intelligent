#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SOC intelligent - Detection d'anomalies sur les logs Zeek (conn.log).
Entrainement en mode novelty sur le trafic normal, detection des attaques."""
import sys
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.metrics import confusion_matrix, classification_report

NORMAL = "/home/hiba/normal_conn.log"
ALL    = "/home/hiba/all_conn.log"

def lire_conn(path):
    cols = None
    with open(path) as f:
        for line in f:
            if line.startswith("#fields"):
                cols = line.strip().split("\t")[1:]
                break
    if cols is None:
        sys.exit("Format conn.log invalide : ligne #fields introuvable")
    return pd.read_csv(path, sep="\t", comment="#", names=cols,
                       na_values="-", low_memory=False)

# 1. Chargement et etiquetage (attaque = connexions absentes du trafic normal)
df = lire_conn(ALL)
uids_normal = set(lire_conn(NORMAL)["uid"])
df["label"] = np.where(df["uid"].isin(uids_normal), "normal", "attaque")
print("=== Jeu de donnees ==="); print(df["label"].value_counts()); print()

# 2. Caracteristiques
num = ["duration","orig_bytes","resp_bytes","orig_pkts","resp_pkts",
       "orig_ip_bytes","resp_ip_bytes","id.resp_p"]
for c in num:
    df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)
cat = pd.get_dummies(df[["proto","conn_state"]].fillna("na"),
                     prefix=["proto","state"])
X = pd.concat([df[num], cat], axis=1).astype(float)

# 3. Normalisation
Xs = StandardScaler().fit_transform(X)

# 4. Entrainement sur le trafic NORMAL uniquement
mask = (df["label"] == "normal").values
model = IsolationForest(n_estimators=200, contamination=0.03, random_state=42)
model.fit(Xs[mask])

# 5. Prediction sur tout le trafic (1=normal, -1=anomalie)
df["prediction"] = np.where(model.predict(Xs) == -1, "attaque", "normal")

# 6. Evaluation
cm = confusion_matrix(df["label"], df["prediction"], labels=["normal","attaque"])
print("=== Matrice de confusion ===")
print(pd.DataFrame(cm, index=["reel_normal","reel_attaque"],
                   columns=["predit_normal","predit_attaque"])); print()
print("=== Rapport de classification ===")
print(classification_report(df["label"], df["prediction"],
                            labels=["attaque","normal"], digits=3))
va, vn = df[df.label=="attaque"], df[df.label=="normal"]
print(f"Taux de detection des attaques : {(va.prediction=='attaque').mean()*100:.1f} %")
print(f"Taux de faux positifs (normal) : {(vn.prediction=='attaque').mean()*100:.1f} %")

# 7. Visualisation PCA 2D
p = PCA(n_components=2, random_state=42).fit_transform(Xs)
plt.figure(figsize=(9,6))
for lab,coul,m in [("normal","#2e7d32","o"),("attaque","#c62828","x")]:
    i = (df.label==lab).values
    plt.scatter(p[i,0], p[i,1], c=coul, marker=m, s=18, alpha=0.6, label=f"{lab} (reel)")
d = (df.prediction=="attaque").values
plt.scatter(p[d,0], p[d,1], facecolors="none", edgecolors="#1565c0",
            s=70, linewidths=1.2, label="detecte comme anomalie")
plt.title("SOC intelligent - Isolation Forest sur conn.log Zeek")
plt.xlabel("Composante 1"); plt.ylabel("Composante 2")
plt.legend(); plt.tight_layout()
plt.savefig("/home/hiba/soc_ml_result.png", dpi=120)
df[["ts","id.orig_h","id.resp_h","id.resp_p","proto","conn_state",
    "label","prediction"]].to_csv("/home/hiba/soc_ml_resultats.csv", index=False)
print("\nGraphique : /home/hiba/soc_ml_result.png")
print("Resultats : /home/hiba/soc_ml_resultats.csv")
