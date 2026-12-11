# Prints the rows of the table of running times by step and the data of
# Figure 1 of the paper. It reuses the first part of gen.py, so run it from
# this folder:
#     python3 gen2.py <results-folder>
exec(open('gen.py').read().split("out=[]")[0])
ph=phases('times_native')
def phmed(c, scheme, codec, t, n, op, fn):
    v=[fn(p) for k,p in ph.items() if k[1]==scheme and k[2]==codec and k[3]==str(t) and k[4]==str(n) and k[5]==op and CLS[mod[k[0]]]==c]
    return st.median(v) if v else None
D=lambda p:p.get('disperse',p.get('recover'))
PK=lambda p:p.get('serialize',p.get('parse'))
CO=lambda p:p.get('compress',p.get('decompress'))
AE=lambda p:p.get('encrypt',p.get('decrypt'))+p['shamir']
def fm(x):
    return f'{x:.3f}' if x<0.1 else (f'{x:.2f}')
print('%% tab:breakdown')
for c in ORDER:
  for op,name in [('share','Sharing'),('reconstruct','Reconstr.')]:
    a=[phmed(c,'thien-lin','-',4,8,op,lambda p:p['total']-D(p)), phmed(c,'thien-lin','-',4,8,op,D),
       phmed(c,'kanso-ghebleh','-',4,8,op,lambda p:p['total']-D(p)-PK(p)), phmed(c,'kanso-ghebleh','-',4,8,op,D), phmed(c,'kanso-ghebleh','-',4,8,op,PK),
       phmed(c,'practical','jpegls',4,8,op,CO), phmed(c,'practical','htj2k',4,8,op,CO), phmed(c,'practical','jpegls',4,8,op,AE), phmed(c,'practical','jpegls',4,8,op,D)]
    P=[fm(x) for x in a]; P[7]=f'{a[7]:.3f}' if a[7]<1 else f'{a[7]:.2f}'
    print((c if op=='share' else ''),'&',name,'&',' & '.join(P),r'\\')
print('%% fig:breakdown')
for t,n in [(4,8),(32,64)]:
    rows=[]
    for c in ORDER:
        T=phmed(c,'thien-lin','-',t,n,'share',lambda p:p['total'])
        rows.append(('TL',[phmed(c,'thien-lin','-',t,n,'share',lambda p:p['total']-D(p)),0,0,phmed(c,'thien-lin','-',t,n,'share',D),0],T))
        if t==4: rows.append(('KG',[phmed(c,'kanso-ghebleh','-',t,n,'share',lambda p:p['total']-D(p)-PK(p)),0,0,phmed(c,'kanso-ghebleh','-',t,n,'share',D),phmed(c,'kanso-ghebleh','-',t,n,'share',PK)],T))
        rows.append(('Pr',[0,phmed(c,'practical','jpegls',t,n,'share',CO),phmed(c,'practical','jpegls',t,n,'share',AE),phmed(c,'practical','jpegls',t,n,'share',D),0],T))
    for j in range(5):
        if t==32 and j==4: continue
        print(r'\addplot[fill=c%d,draw=none] coordinates {'%(j+1)+''.join(f'({100*r[1][j]/r[2]:.1f},{i})' for i,r in enumerate(rows))+'};')
    # percentages for text
    for c in ORDER:
        T=phmed(c,'thien-lin','-',t,n,'share',lambda p:p['total'])
        print('%%',t,c,'TL enc%%=',round(100*phmed(c,'thien-lin','-',t,n,'share',lambda p:p['total']-D(p))/T,1),'TLdisp%%',round(100*phmed(c,'thien-lin','-',t,n,'share',D)/T,1),'Prdisp%%',round(100*phmed(c,'practical','jpegls',t,n,'share',D)/T,1))
phC=phases('codecs')
modc={os.path.basename(r['image']):r['modality'] for r in cod}
def phc(c,codec,op):
    v=[CO(p) for k,p in phC.items() if k[1]=='practical' and k[2]==codec and k[3]=='4' and k[4]=='8' and k[5]==op and CLS[modc[k[0]]]==c]
    return st.median(v)
print('%% tab:codecs')
for c in ORDER:
    g=lambda rows,cd,k: V(rows,c,k,scheme='practical',codec=cd,t=4,n=8)
    a=[g(nat,'jpegls','compression_ratio'),g(nat,'htj2k','compression_ratio'),g(cod,'jxl','compression_ratio'),
       phmed(c,'practical','jpegls',4,8,'share',CO),phmed(c,'practical','htj2k',4,8,'share',CO),phc(c,'jxl','share'),
       phmed(c,'practical','jpegls',4,8,'reconstruct',CO),phmed(c,'practical','htj2k',4,8,'reconstruct',CO),phc(c,'jxl','reconstruct')]
    print(c,'&',' & '.join(f2(x) for x in a),r'\\')
