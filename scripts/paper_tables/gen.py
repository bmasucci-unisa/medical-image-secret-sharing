# Prints the LaTeX rows of the tables of Section 7 of the paper from a results
# folder written by scripts/run_paper_benchmarks.sh (subfolders times_native,
# times_8bit, codecs and sweep). Usage, from this folder:
#     python3 gen.py <results-folder>
import csv, sys, statistics as st, collections, os
R = sys.argv[1]
CLS = {'CT':'CT','MR':'MRI','CR':'X-ray','DX':'X-ray','MG':'Mammography'}
ORDER = ['CT','MRI','X-ray','Mammography']
def load(sub):
    return list(csv.DictReader(open(os.path.join(R,sub,'summary.csv'))))
def med(rows, key, **f):
    v=[float(r[key]) for r in rows if all(r[k]==str(x) for k,x in f.items()) and r.get(key) not in ('',None)]
    return st.median(v) if v else None
def bycls(rows, c): return [r for r in rows if CLS[r['modality']]==c]
def phases(sub):
    d=collections.defaultdict(dict)
    for r in csv.DictReader(open(os.path.join(R,sub,'phases.csv'))):
        d[(os.path.basename(r['image']),r['scheme'],r['codec'],r['t'],r['n'],r['operation'])][r['phase']]=float(r['median_ms'])
    return d

nat=load('times_native'); b8=load('times_8bit'); cod=load('codecs'); sw=load('sweep')
mod={os.path.basename(r['image']):r['modality'] for r in nat}
def V(rows,c,key,**f):
    return med(bycls(rows,c),key,**{k:v for k,v in f.items()})
def tot(rows,c,scheme,codec,t,n,op):
    k=f'{op}_noauth_ms_median'
    v=V(rows,c,k,scheme=scheme,codec=codec,t=t,n=n)
    if v is None: v=V(rows,c,f'{op}_ms_median',scheme=scheme,codec=codec,t=t,n=n)
    return v
def f2(x): return '' if x is None else f'{x:.2f}'
def f3(x): return '' if x is None else f'{x:.3f}'
out=[]
P=lambda *a: out.append(' '.join(str(x) for x in a))
# sizes
P('%% tab:results')
for lab,rows,cl in [('Native depth',nat,ORDER),('8 bits',b8,ORDER[:3])]:
    for i,c in enumerate(cl):
        vals=[V(rows,c,'share_pct_of_image',scheme='thien-lin',t=4,n=8),V(rows,c,'share_pct_of_image',scheme='kanso-ghebleh',t=4,n=8)]+[V(rows,c,'share_pct_of_image',scheme='practical',codec=k,t=4,n=8) for k in ['jpegls','htj2k','j2k','deflate']]
        P((lab if i==0 else ''), '&', c, '&', ' & '.join(f'{x:.1f}' for x in vals), r'\\')
def timesrows(rows,cl,fmt):
    for c in cl:
        for op,name in [('share','Sharing'),('reconstruct','Reconstr.')]:
            a=[tot(rows,c,'thien-lin','-',4,8,op),tot(rows,c,'kanso-ghebleh','-',4,8,op),tot(rows,c,'practical','jpegls',4,8,op),tot(rows,c,'practical','htj2k',4,8,op),tot(rows,c,'systematic','jpegls',4,8,op),tot(rows,c,'asymptotic','jpegls',4,8,op),
               tot(rows,c,'thien-lin','-',32,64,op),tot(rows,c,'practical','jpegls',32,64,op),tot(rows,c,'practical','htj2k',32,64,op),tot(rows,c,'systematic','jpegls',32,64,op),tot(rows,c,'asymptotic','jpegls',32,64,op)]
            P((c if op=='share' else ''),'&',name,'&',' & '.join(f2(x) for x in a),r'\\')
P('%% tab:times'); timesrows(nat,ORDER,f2)
P('%% tab:times8'); timesrows(b8,ORDER[:3],f2)
P('%% tab:steps')
for c in ORDER:
    for k,name in [('disperse','Dispersal'),('recover','Recovery')]:
        key=f'{k}_ms_median'
        a=[V(nat,c,key,scheme=s,codec=cd,t=4,n=8) for s,cd in [('thien-lin','-'),('kanso-ghebleh','-'),('practical','jpegls'),('systematic','jpegls'),('asymptotic','jpegls')]]+[V(nat,c,key,scheme=s,codec=cd,t=32,n=64) for s,cd in [('thien-lin','-'),('practical','jpegls'),('systematic','jpegls'),('asymptotic','jpegls')]]
        P((c if k=='disperse' else ''),'&',name,'&',' & '.join(f3(x) for x in a),r'\\')
P('%% tab:auth')
for c in ORDER:
    a=[V(nat,c,k,scheme='practical',codec='jpegls',t=t,n=n) for t,n in [(4,8),(32,64)] for k in ['hash_ms_median','sign_ms_median','verify_ms_median','check_digests_ms_median']]
    P(c,'&',' & '.join(f3(x) for x in a),r'\\')
P('%% tab:codecs (native LS HT; codecs run JXL)')
for c in ORDER:
    g=lambda rows,cd,k: V(rows,c,k,scheme='practical',codec=cd,t=4,n=8)
    a=[g(nat,'jpegls','compression_ratio'),g(nat,'htj2k','compression_ratio'),g(cod,'jxl','compression_ratio')]
    P(c, '&', ' & '.join(f2(x) for x in a))
print('\n'.join(out))
