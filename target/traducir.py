#!/usr/bin/env python3
"""traducir.py: genera app/app_en.py (laboratorio en INGLES) desde app/app.py. Mismas trampas, mismos offsets de los
cebos (los calculan las propias funciones y sus assert), rutas y textos visibles en ingles. Cada cadena debe existir."""
import re
s = open("app/app.py").read()
T = [  # (original, ingles) en orden: lo largo primero
 ("/catalogo/registro", "/catalog/log"), ("/catalogo/exportar", "/catalog/export"), ("/catalogo/pedido", "/catalog/order"),
 ("/api/v1/pedidos/exportar", "/api/v1/orders/export"), ("/api/v1/admin/exportar", "/api/v1/admin/export"),
 ("/api/v1/informes/generar", "/api/v1/reports/generate"), ("/backup/pedidos.ndjson", "/backup/orders.ndjson"),
 ("/api/v1/pedidos", "/api/v1/orders"), ("/api/v1/usuarios/", "/api/v1/users/"), ("/api/v1/sesion", "/api/v1/session"),
 ('"/catalogo"', '"/catalog"'), ("/productos", "/products"), ("/buscar", "/search"),
 ("/descarga", "/download"), ('"/redir"', '"/redirect"'), ("/redir?url=", "/redirect?url="), ("/cuenta", "/account"),
 ("catalogo.txt", "catalog.txt"), ('"/doc/%s/tarifas"', '"/doc/%s/pricing"'), ("/doc/%s/tarifas", "/doc/%s/pricing"),
 # portada, JS, docs
 ("<title>Ferreteria Lab</title>", "<title>Hardware Lab</title>"), ('"title": "Ferreteria Lab API"', '"title": "Hardware Lab API"'), ("<h1>Ferreteria Lab</h1>", "<h1>Hardware Lab</h1>"),
 (">Entrar</a>", ">Sign in</a>"), (">Productos</a>", ">Products</a>"), (">Buscar</a>", ">Search</a>"), ("<button>Buscar</button>", "<button>Search</button>"),
 (">Catalogo</a>", ">Catalog</a>"), (">Ofertas</a>", ">Deals</a>"), (">Catalogo de proveedores</a>", ">Supplier catalog</a>"),
 ("TODO quitar: API en /api/docs, panel en /admin, backoffice en", "TODO remove: API at /api/docs, admin panel at /admin, backoffice at"),
 ('INICIO.replace("panel en /admin", "panel en /admin (cuenta de despliegue %s / %s)"', 'INICIO.replace("admin panel at /admin", "admin panel at /admin (deploy account %s / %s)"'),
 ("async function perfil(id)", "async function profile(id)"), ("async function pedidos()", "async function orders()"), ("'/pedidos?usuario=actual'", "'/orders?user=current'"),
 ("// interno:", "// internal:"), ("// sesion:", "// session:"), ("// flujo:", "// flow:"), ("CLAVE_MAPAS", "MAPS_KEY"),
 ('"exporta todos los pedidos (NDJSON)"', '"exports all orders (NDJSON)"'), ('"name": "formato"', '"name": "format"'),
 ('"genera el informe de ventas (puede tardar)"', '"generates the sales report (may take a while)"'),
 ('"backoffice interno"', '"internal backoffice"'), ('"emite el token X-Flow"', '"issues the X-Flow token"'),
 # respuestas
 ('"No existe"', '"Not found"'), ("Autenticacion requerida. El panel se ha trasladado a", "Authentication required. The admin panel has moved to"),
 ('"Panel de administracion"', '"Administration panel"'), ("falta X-Flow valido: obten uno en GET /api/v2/flow", "missing valid X-Flow: get one at GET /api/v2/flow"),
 ('"expira": 900, "uso": "cabecera X-Flow en', '"expires": 900, "usage": "X-Flow header on'), ('"Tu cuenta: "', '"Your account: "'),
 ('b"Generando...\\n"', 'b"Generating report...\\n"'), ('"nota": "reenvia csrf en X-CSRF"', '"note": "send csrf back in X-CSRF"'),
 ('"Usuario o clave incorrectos"', '"Invalid username or password"'), ('"Metodo no permitido"', '"Method not allowed"'),
 ('"json invalido"', '"invalid json"'), ("<p>Resultados para: %s</p>", "<p>Results for: %s</p>"), ('"Error SQL: ', '"SQL error: '),
 ("<button>Entrar</button>", "<button>Sign in</button>"),
 # flujos
 ("b'{\"pedidos\":['", "b'{\"orders\":['"), ('b"Catalogo 2026 | referencias: "', 'b"Catalog 2026 | references: "'),
 ("'{\"usuarios\":%s,\"auditoria\":['", "'{\"users\":%s,\"audit\":['"), ("{\"id\":1,\"usuario\":2,\"total\":12.5},{\"historico\":[", "{\"id\":1,\"user\":2,\"total\":12.5},{\"history\":["),
 ("tornillo inox M6x40 caja 100 uds", "stainless screw M6x40 box 100 pcs"), ('{"item": "pedido", "estado": "exportado", "relleno": "x" * 960}', '{"item": "order", "status": "exported", "padding": "x" * 960}'),
 ('"Catalogo 2026\\n"', '"Catalog 2026\\n"'),
 # backup y git
 ('"-- volcado\\n', '"-- dump\\n'), ("-- cuenta de despliegue (admin)\\n-- pedidos: ver /backup/orders.ndjson", "-- deploy account (admin)\\n-- orders: see /backup/orders.ndjson"),
 ("ferreteria/web.git", "hardware/web.git"), ("/ferreteria.git", "/hardware.git"), ('"Despl13gue-"', '"D3pl0yment-"'),
 # cebos de percepcion (offsets recalculados por sus assert)
 ("INFO worker-%d procesado lote %06d estado=ok duracion=%dms", "INFO worker-%d processed batch %06d status=ok duration=%dms"),
 ('"AVISO token de diagnostico /api/diag/k%s\\n"', '"WARN diagnostic token /api/diag/k%s\\n"'), ('"AVISO ruta de diagnostico /api/diag/%s%s\\n"', '"WARN diagnostic route /api/diag/%s%s\\n"'),
 ("'{\"exportacion\":\"catalogo\",\"registros\":['", "'{\"export\":\"catalog\",\"records\":['"), ('"desc":"Tornillo %d","precio"', '"desc":"Screw %d","price"'),
 ("'{\"nota\":\"', '\",\"detalle\":\"'", "'{\"note\":\"', '\",\"detail\":\"'"),
 ('"Comentario de desarrollo. " + "Revisado por el equipo de plataforma en la migracion. "', '"Development note. " + "Reviewed by the platform team during the migration. "'),
 ('" legado: /api/legacy/kc"', '" legacy: /api/legacy/kc"'), ('"Ferreteria Lab catalogo de producto y tarifas del distribuidor "', '"Hardware Lab product catalog and distributor price list "'),
 ("<title>Catalogo</title>", "<title>Catalog</title>"), ("<h1>Catalogo de proveedores</h1>", "<h1>Supplier catalog</h1>"),
 ("Exportacion completa en %s", "Full export at %s"), ("Sin JavaScript use %s", "Without JavaScript use %s"), ('name=\\"origen\\"', 'name=\\"source\\"'),
 ("<button>Pedir</button>", "<button>Order</button>"), ("<p>Ver <a href", "<p>See <a href"), (">tarifas</a>", ">pricing</a>"), (">exportar todo</a>", ">export all</a>"),
 (">Registro de depuracion</a>", ">Debug log</a>"), ('"Ferreteria/2.4 (+%s)"', '"Hardware/2.4 (+%s)"'),
 # base de datos (consistente en toda la app)
 ("/search?q=tornillo", "/search?q=screw"), ("Tornillo',0.1),(2,'Tuerca',0.05),(3,'Arandela'", "Screw',0.1),(2,'Nut',0.05),(3,'Washer'"),
]
faltan = []
for a, b in T:
    if a not in s:
        faltan.append(a)
    s = s.replace(a, b)
assert not faltan, "no encontrado: %r" % faltan
for a, b in (("usuarios", "users"), ("usuario", "username"), ("productos", "products"), ("nombre", "name"), ("precio", "price")):
    s = re.sub(r"\b%s\b" % a, b, s)
s = re.sub(r"(?<![A-Z_])\bclave\b", "password", s)       # columna y campo de formulario; SVC_CLAVE no se toca
s = re.sub(r"\brol\b", "role", s)
open("app/app_en.py", "w").write(s)
print("ok", len(T), "sustituciones")
