from dashboard.app import create_app
from shared.models import db
from shared.schema import (
    ensure_groups_schema, ensure_ownership_schema, ensure_repo_config_schema,
)

app = create_app()

with app.app_context():
    # Create all tables in PostgreSQL/SQLite based on the models. No user is
    # created here: DG-C03 removed the shipped default administrator account.
    db.create_all()
    print("✅ All tables created successfully.")

    # Patch 15/16: idempotent, non-destructive upgrades for existing databases.
    # Failures are logged by the schema helpers and never shown to users.
    ensure_ownership_schema(db)
    ensure_groups_schema(db)
    ensure_repo_config_schema(db)

    print("No default user was created.")
    print("Create the first admin with:")
    print("  python create_user.py <username> --admin")
