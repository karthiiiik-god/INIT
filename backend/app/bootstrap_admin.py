"""Create the first SHIELD super admin from a trusted local console."""
from getpass import getpass
import os
import re
import uuid

from sqlalchemy import select

from app.database import Base, SessionLocal, engine
from app.models import AppUser, IdentityEmployee
from app.security.passwords import hash_password


def main() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        existing = db.scalar(select(IdentityEmployee.employee_id).where(
            IdentityEmployee.assigned_role == "SUPER_ADMIN",
            IdentityEmployee.account_status == "ACTIVE",
        ).limit(1))
        if existing:
            raise SystemExit("An active super admin already exists; use the SHIELD admin account workflow.")

        print("Create the first SHIELD super admin. This is a simulated SHIELD identity, not Windows/AD authentication.")
        employee_id = input("Employee ID: ").strip()
        full_name = input("Full name: ").strip()
        email = input("Company email: ").strip().casefold()
        department = input("Department: ").strip()
        password = getpass("Password (12+ characters, upper/lowercase and a number): ")
        confirm = getpass("Confirm password: ")
        if not all((employee_id, full_name, department)) or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise SystemExit("Employee ID, full name, department, and a valid email are required.")
        if len(password) < 12 or not any(char.islower() for char in password) or not any(char.isupper() for char in password) or not any(char.isdigit() for char in password):
            raise SystemExit("Password must be at least 12 characters and include lowercase, uppercase, and a number.")
        if password != confirm:
            raise SystemExit("Passwords do not match.")
        employee = IdentityEmployee(
            employee_id=employee_id, full_name=full_name, company_email=email,
            department=department, designation="", assigned_role="SUPER_ADMIN",
        )
        db.add(AppUser(id=str(uuid.uuid4()), employee=employee, password_hash=hash_password(password)))
        try:
            db.commit()
        except Exception as exc:
            db.rollback()
            raise SystemExit(f"Could not create the super admin. Check for a duplicate employee ID/email. ({type(exc).__name__})") from exc
        print(f"Created SHIELD super admin {employee_id} ({email}).")
        if os.getenv("SHIELD_OTP_MODE", "demo").casefold() == "demo":
            print("Login MFA writes codes to the .dev_mailbox folder. Configure SHIELD_OTP_MODE=smtp and SMTP settings for email delivery.")


if __name__ == "__main__":
    main()
