from api.routes import router
twin = [r for r in router.routes if hasattr(r, 'path') and '/twin/' in r.path]
print(f'Total routes: {len(router.routes)}')
print(f'Twin routes:  {len(twin)}')
for r in sorted(twin, key=lambda x: x.path):
    m = ','.join(sorted(r.methods)) if hasattr(r, 'methods') and r.methods else 'GET'
    print(f'  {m:8} {r.path}')
