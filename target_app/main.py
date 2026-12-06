# target_app/main.py
import re
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="QA-Pilot Benchmark Target Portal")

# Seeded DB with unmasked PII (Benchmark 2)
USERS_DB = [
    {"id": 1, "name": "Ayesha Khan", "email": "ayesha.khan@example.pk", "cnic": "61101-1234567-1", "role": "user"},
    {"id": 2, "name": "Bilal Ahmed", "email": "bilal.admin@example.pk", "cnic": "35202-9876543-9", "role": "admin"},
]

class OrderPayload(BaseModel):
    item_id: str
    quantity: int
    promo_code: str | None = None

@app.get("/", response_class=HTMLResponse)
def get_checkout_page():
    # Benchmark 1: Original '#submit-order-btn' was refactored to '#btn-confirm-purchase-v2'
    return """
    <!DOCTYPE html>
    <html>
    <head><title>Target Checkout</title></head>
    <body>
        <h1>Express Checkout</h1>
        <form id="checkout-form">
            <label for="item-field">Item SKU</label>
            <input id="item-field" name="item_id" value="LAPTOP-PRO" />
            <label for="qty-field">Quantity</label>
            <input id="qty-field" name="quantity" type="number" value="1" />
            <button id="btn-confirm-purchase-v2" type="button" onclick="document.getElementById('status').innerText='Order Placed'">
                Complete Checkout
            </button>
        </form>
        <p id="status">Pending</p>
    </body>
    </html>
    """

@app.post("/api/login")
def login():
    return {"access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.mock_token"}

@app.get("/api/users")
def list_users():
    # Benchmark 2 Defect: Returns 200 OK while leaking raw CNIC & email addresses
    return {"status": "success", "data": USERS_DB}

@app.post("/api/orders")
def create_order(order: OrderPayload):
    # Benchmark 3 Defect: Unhandled division/logic crash when quantity < 0
    if order.quantity < 0:
        raise ZeroDivisionError("Unhandled negative quantity calculation in discount engine!")
    return {"order_id": "ORD-901", "item": order.item_id, "total": order.quantity * 100}