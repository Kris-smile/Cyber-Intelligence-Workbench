from getpass import getpass
from uuid import uuid4

from sqlalchemy.exc import IntegrityError

from ciw.auth import hasher
from ciw.config import engine
from ciw.main import Login
from ciw.schema import audit_events, users


def main():
    login = input("管理员账号: ")
    password = getpass("管理员口令: ")
    if len(password) < 14 or password != getpass("确认口令: "):
        raise SystemExit("口令需要至少 14 个字符且两次输入一致。")
    body = Login(login=login, password=password)
    user_id = uuid4()
    try:
        with engine().begin() as connection:
            connection.execute(users.insert().values(
                id=user_id, login_key=body.login.lower(), password_hash=hasher.hash(body.password),
                role="admin", active=True,
            ))
            connection.execute(audit_events.insert().values(
                id=uuid4(), actor_service="bootstrap", action="account.created", object_type="user",
                object_id=user_id, safe_details={"role": "admin"},
            ))
    except IntegrityError:
        raise SystemExit("账号无法创建，请检查是否已经存在。") from None


if __name__ == "__main__":
    main()
