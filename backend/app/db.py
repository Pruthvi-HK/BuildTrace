from collections.abc import Generator

from sqlmodel import Session, create_engine

from backend.app.config import get_settings

settings = get_settings()
if settings.app_environment in {"production", "demonstration"}:
    connect_args = {"connect_timeout": 5}
    if settings.app_environment == "demonstration":
        connect_args.update(channel_binding="require", gssencmode="disable")
    engine = create_engine(
        settings.database_url,
        pool_pre_ping=True,
        hide_parameters=True,
        pool_size=settings.database_pool_size,
        max_overflow=0,
        pool_timeout=4,
        connect_args=connect_args,
    )
else:
    engine = create_engine(settings.database_url, pool_pre_ping=True)


def get_session() -> Generator[Session, None, None]:
    with Session(engine) as session:
        yield session
