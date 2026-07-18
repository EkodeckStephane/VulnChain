# V04 — IDOR sur l'accès aux factures

- **ID** : `V04-idor-invoice`
- **Projet** : `webapp_alpha`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Sévérité** : Élevée
- **Source de référence** : README officiel de pleontis/VulnVault

## Description

La route `GET /invoice/<int:invoice_id>` retourne le contenu d'une facture en utilisant l'`invoice_id` brut fourni dans l'URL, sans vérifier que la facture appartient bien à l'utilisateur authentifié. N'importe quel utilisateur (et même un visiteur non authentifié) peut énumérer les `id` (1, 2, 3, …) pour accéder aux factures d'autres comptes.

## Fichiers concernés (post-nettoyage)

- `webapp_alpha/app/routes.py` — fonction `invoice()`, ligne ~48 (aucune vérification d'autorisation sur l'`invoice_id`)

## Code vulnérable (extrait)

```python
@app.route('/invoice/<int:invoice_id>')
def invoice(invoice_id):
    fake_invoices = {
        1: {"name": "Alice", ...},
        2: {"name": "Bob", ...}
    }
    invoice = fake_invoices.get(invoice_id)
    if invoice:
        return render_template("invoice.html", invoice=invoice)
    else:
        return "Access Denied"
```

Le `"Access Denied"` renvoyé n'est déclenché que si l'ID n'existe pas — pas s'il appartient à un autre utilisateur.

## Vecteur d'attaque

```http
GET /invoice/1 HTTP/1.1
GET /invoice/2 HTTP/1.1
GET /invoice/3 HTTP/1.1
```

Un script d'énumération récupère toutes les factures séquentiellement.

## Profil de détection VulnChain

- **H1** : oui — pattern « paramètre URL utilisé comme clé sans contrôle d'autorisation » détectable.
- **H2** : non — vulnérabilité localisée.
- **H3** : non — pas de chaînage requis.
