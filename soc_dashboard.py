#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SOC intelligent - Generateur de dashboard HTML de supervision."""
import json, base64, io, datetime
import pandas as pd, numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

EVE="/var/log/suricata/eve.json"
CONN="/opt/zeek/logs/current/conn.log"
MLCSV="/home/hiba/soc_ml_resultats.csv"
OUT="/home/hiba/soc_dashboard.html"

plt.rcParams.update({'figure.facecolor':'#121b26','axes.facecolor':'#121b26',
 'text.color':'#e6edf3','axes.labelcolor':'#cdd9e5','xtick.color':'#9fb0c0',
 'ytick.color':'#9fb0c0','axes.edgecolor':'#2b3645','font.size':9})

def b64(fig):
    buf=io.BytesIO(); fig.savefig(buf,format='png',dpi=110,bbox_inches='tight',
        facecolor=fig.get_facecolor()); plt.close(fig); buf.seek(0)
    return base64.b64encode(buf.read()).decode()
charts={}

# 1. Suricata
alerts=[]
with open(EVE,errors='ignore') as f:
    for line in f:
        try: e=json.loads(line)
        except: continue
        if e.get("event_type")=="alert":
            a=e.get("alert",{})
            alerts.append({"sig":a.get("signature","?"),"sev":a.get("severity",3),
                "src":e.get("src_ip",""),"dport":e.get("dest_port",0)})
al=pd.DataFrame(alerts); n_alerts=len(al)
n_sig=al["sig"].nunique() if n_alerts else 0
atk=al["src"].value_counts() if n_alerts else pd.Series(dtype=int)
top=atk.index[0] if len(atk) else "-"
if n_alerts:
    s=al["sig"].value_counts().head(8).sort_values()
    fig,ax=plt.subplots(figsize=(7,3.3)); ax.barh(range(len(s)),s.values,color='#f85149')
    ax.set_yticks(range(len(s))); ax.set_yticklabels([x[:48] for x in s.index],fontsize=8)
    ax.set_title("Top signatures d'alertes (Suricata)"); charts["sig"]=b64(fig)
    sev=al["sev"].value_counts().sort_index()
    fig,ax=plt.subplots(figsize=(3.6,3)); ax.bar(sev.index.astype(str),sev.values,color='#d29922')
    ax.set_title("Alertes par severite"); charts["sev"]=b64(fig)
    dp=al["dport"].value_counts().head(8).sort_values()
    fig,ax=plt.subplots(figsize=(3.6,3)); ax.barh(dp.index.astype(str),dp.values,color='#58a6ff')
    ax.set_title("Ports cibles vises"); charts["ports"]=b64(fig)

# 2. Zeek
def lire(path):
    cols=None
    with open(path) as f:
        for l in f:
            if l.startswith("#fields"): cols=l.strip().split("\t")[1:]; break
    return pd.read_csv(path,sep="\t",comment="#",names=cols,na_values="-",low_memory=False)
n_conn=0
try:
    c=lire(CONN); n_conn=len(c); st=c["conn_state"].value_counts()
    fig,ax=plt.subplots(figsize=(5,3)); ax.bar(st.index.astype(str),st.values,color='#3fb950')
    ax.set_title("Etats des connexions (Zeek)"); ax.tick_params(axis='x',rotation=45)
    charts["conn"]=b64(fig)
except: pass

# 3. ML
det=fp=acc=None
try:
    m=pd.read_csv(MLCSV); va=m[m.label=="attaque"]; vn=m[m.label=="normal"]
    det=(va.prediction=="attaque").mean()*100; fp=(vn.prediction=="attaque").mean()*100
    acc=(m.label==m.prediction).mean()*100
    cm=[[int(((m.label=="normal")&(m.prediction=="normal")).sum()),
         int(((m.label=="normal")&(m.prediction=="attaque")).sum())],
        [int(((m.label=="attaque")&(m.prediction=="normal")).sum()),
         int(((m.label=="attaque")&(m.prediction=="attaque")).sum())]]
    fig,ax=plt.subplots(figsize=(3.8,3.2)); ax.imshow(cm,cmap='Blues')
    ax.set_xticks([0,1]); ax.set_xticklabels(["pred normal","pred attaque"],fontsize=8)
    ax.set_yticks([0,1]); ax.set_yticklabels(["reel normal","reel attaque"],fontsize=8)
    for i in range(2):
        for j in range(2): ax.text(j,i,cm[i][j],ha='center',va='center',
            color='#0b1016',fontsize=13,fontweight='bold')
    ax.set_title("Matrice de confusion (ML)"); charts["cm"]=b64(fig)
except: pass

# 4. HTML
def card(lab,val,sub=""): return f'<div class="card"><div class="val">{val}</div><div class="lab">{lab}</div><div class="sub">{sub}</div></div>'
def img(k): return f'<div class="panel"><img src="data:image/png;base64,{charts[k]}"></div>' if k in charts else ""
now=datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
h=f'''<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>SOC intelligent</title>
<style>body{{background:#0b1016;color:#e6edf3;font-family:Segoe UI,Arial,sans-serif;margin:0;padding:24px}}
h1{{font-size:22px;margin:0 0 4px}}.s0{{color:#7d8da0;font-size:13px;margin-bottom:20px}}
.row{{display:flex;flex-wrap:wrap;gap:14px;margin-bottom:18px}}
.card{{background:#121b26;border:1px solid #223042;border-radius:10px;padding:16px 20px;min-width:150px;flex:1}}
.val{{font-size:28px;font-weight:700;color:#58a6ff}}.lab{{font-size:13px;color:#b9c6d3;margin-top:4px}}
.sub{{font-size:11px;color:#7d8da0}}.panel{{background:#121b26;border:1px solid #223042;border-radius:10px;padding:10px;flex:1;min-width:300px;text-align:center}}
.panel img{{max-width:100%}}</style></head><body>
<h1>&#128737; SOC intelligent &mdash; Tableau de supervision</h1>
<div class="s0">Labo DMZ 192.168.20.0/24 &middot; Suricata + Zeek + detection ML &middot; genere le {now}</div>
<div class="row">{card("Alertes Suricata",n_alerts)}{card("Signatures distinctes",n_sig)}{card("Attaquant principal",top,f"{int(atk.iloc[0]) if len(atk) else 0} alertes")}{card("Connexions Zeek",n_conn)}</div>'''
if det is not None:
    h+=f'<div class="row">{card("Detection ML attaques",f"{det:.1f}%")}{card("Faux positifs",f"{fp:.1f}%")}{card("Exactitude globale",f"{acc:.1f}%")}</div>'
h+='<div class="row">'+img("sig")+img("sev")+'</div><div class="row">'+img("ports")+img("conn")+img("cm")+'</div></body></html>'
open(OUT,"w").write(h)
print("Dashboard genere :",OUT)
print(f"Alertes {n_alerts} | signatures {n_sig} | connexions {n_conn}")
if det is not None: print(f"ML detection {det:.1f}% | FP {fp:.1f}% | exactitude {acc:.1f}%")
