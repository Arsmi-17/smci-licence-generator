#!/usr/bin/env python3
"""Create or update a login user for the licence generator.

Login is enforced now, and users live in the same Supabase table as the
licences, so there has to be a way to make the first one - otherwise turning
login on locks you out of your own tool.

Deliberately a script rather than a route: an endpoint that creates users is
an endpoint that creates users for whoever finds it.

    python create_user.py harsh
    python create_user.py harsh --contact harsh@craftech360.com

The password is asked for, never passed on the command line, where it would
land in shell history.
"""
import argparse
import getpass
import sys

import app


def main() -> int:
    parser = argparse.ArgumentParser(description="Create or update a licence generator login.")
    parser.add_argument("username")
    parser.add_argument("--contact", default="", help="email or phone, for your own records")
    args = parser.parse_args()

    if not app.SUPABASE_URL or not app.SUPABASE_SERVICE_ROLE_KEY:
        print("SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY are not set in .env", file=sys.stderr)
        return 1

    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat: "):
        print("Passwords do not match.", file=sys.stderr)
        return 1

    # Same routine the developer console calls, so the two cannot disagree
    # about what a user row looks like.
    ok, message = app.create_user(args.username, password, args.contact)
    if not ok:
        print(message, file=sys.stderr)
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
