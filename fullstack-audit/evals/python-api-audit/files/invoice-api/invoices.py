import yaml
from flask import Blueprint, abort, jsonify, render_template_string, request
from flask_login import current_user, login_required
from sqlalchemy import text

from models import Invoice, db

bp = Blueprint("invoices", __name__)


@bp.get("/invoices")
@login_required
def list_invoices():
    rows = Invoice.query.filter_by(owner_id=current_user.id).all()
    return jsonify([row.to_dict() for row in rows])


@bp.get("/invoices/export")
def export_invoices():
    lines = ["id,customer,total"]
    lines += [f"{r.id},{r.customer},{r.total}" for r in Invoice.query.all()]
    return "\n".join(lines), 200, {"Content-Type": "text/csv"}


@bp.get("/invoices/search")
@login_required
def search_invoices():
    q = request.args.get("q", "")
    sql = text(
        f"SELECT id, customer, total FROM invoices "
        f"WHERE owner_id = {current_user.id} AND customer LIKE '%{q}%'"
    )
    return jsonify([dict(row) for row in db.session.execute(sql).mappings()])


@bp.get("/invoices/over")
@login_required
def invoices_over():
    sql = text(
        "SELECT id, customer, total FROM invoices "
        "WHERE owner_id = :owner AND total >= :minimum"
    )
    params = {"owner": current_user.id, "minimum": request.args.get("min", 0, type=int)}
    return jsonify([dict(row) for row in db.session.execute(sql, params).mappings()])


@bp.get("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    invoice = db.session.get(Invoice, invoice_id)
    if invoice is None:
        abort(404)
    return jsonify(invoice.to_dict())


@bp.delete("/invoices/<int:invoice_id>")
@login_required
def delete_invoice(invoice_id):
    invoice = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404()
    db.session.delete(invoice)
    db.session.commit()
    return "", 204


@bp.get("/preview/reminder")
@login_required
def preview_reminder():
    note = request.args.get("note", "")
    return render_template_string("<h1>Payment reminder</h1><p>" + note + "</p>")


@bp.get("/preview/receipt")
@login_required
def preview_receipt():
    note = request.args.get("note", "")
    return render_template_string("<h1>Receipt</h1><p>{{ note }}</p>", note=note)


@bp.post("/import/invoices")
@login_required
def import_invoices():
    items = yaml.load(request.get_data(as_text=True), Loader=yaml.Loader) or []
    for item in items:
        db.session.add(Invoice(owner_id=current_user.id,
                               customer=str(item["customer"]), total=int(item["total"])))
    db.session.commit()
    return jsonify(imported=len(items)), 201


@bp.post("/import/preferences")
@login_required
def import_preferences():
    prefs = yaml.load(request.get_data(as_text=True), Loader=yaml.SafeLoader)
    return jsonify(preferences=prefs)
