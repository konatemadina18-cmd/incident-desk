
"""Secure search for the local synthetic SQL injection exercise only."""

from django.db import connection
from incidents.models import Incident


def search_incidents(user_id, query):
    if connection.vendor != "sqlite":
        raise RuntimeError(
            "The exercise requires its isolated SQLite database."
        )

    with connection.cursor() as cursor:
        cursor.execute("PRAGMA query_only")
        previous = cursor.fetchone()[0]
        cursor.execute("PRAGMA query_only = ON")

        try:
            results = (
                Incident.objects
                .filter(
                    created_by_id=user_id,
                    title__icontains=query
                )
                .order_by("-created_at", "-pk")
                .values("id", "title", "description")[:20]
            )

            return list(results)

        finally:
            cursor.execute(f"PRAGMA query_only = {int(previous)}")
