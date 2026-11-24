"""Run the local API with backend/.env, without editing Docker configuration."""
import argparse
import os
from pathlib import Path

from dotenv import dotenv_values
import uvicorn


def local_environment(path):
    values = dotenv_values(path)
    mongo = values.get('MONGO_URL') or values.get('MONGO_URI')
    if not values.get('DATABASE_URL') or not mongo or not values.get('JWT_SECRET_KEY'):
        raise ValueError('Local settings need DATABASE_URL, MONGO_URI (or MONGO_URL), and JWT_SECRET_KEY')
    return {**{key: value for key, value in values.items() if value is not None}, 'MONGO_URL': mongo}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file', type=Path, default=Path(__file__).with_name('.env'))
    parser.add_argument('--port', type=int, default=8000)
    args = parser.parse_args()
    try:
        os.environ.update(local_environment(args.env_file))
    except ValueError as exc:
        parser.error(str(exc))
    # Deliberately loopback-only; deployment uses its explicit container setup.
    uvicorn.run('main:app', host='127.0.0.1', port=args.port)


if __name__ == '__main__': main()
