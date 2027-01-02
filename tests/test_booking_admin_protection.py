import datetime
import os
from unittest.mock import patch

import pytest
from flask import Flask
from flask_security import Security, SQLAlchemyUserDatastore, hash_password
from flask_security.utils import verify_password

# Provide safe defaults for environment variables evaluated at import time by Config.
_DEFAULT_ENV = {
    "SECRET_KEY": "test-secret-key",
    "FLASK_SESSION_TYPE": "null",
    "FLASK_SESSION_FILE_THRESHOLD": "250",
    "FLASK_SESSION_LIFETIME_DAYS": "1",
    "SECURITY_PASSWORD_SALT": "test-password-salt",
    "MAIL_PORT": "587",
    "MAIL_DEFAULT_DOMAIN": "example.test",
    "OPEN_AT_TIME_HOUR": "9",
    "OPEN_AT_TIME_MINUTE": "0",
    "CLOSE_AT_TIME_HOUR": "17",
    "CLOSE_AT_TIME_MINUTE": "0",
    "TIME_DELTA_SLOTS_MINUTES": "30",
    "HOW_FAR_IN_FUTURE_CREATE_SLOTS": "10",
    "DEFAULT_PASSWORD": "DefaultBookingPassword123!",
    "ADMINISTRATOR_EMAIL": "admin@studio.test",
    "ADMINISTRATOR_PASSWORD": "AdminOriginalPassword123!",
    "ADMINISTRATOR_NAME": "Studio Admin",
    "ADMINISTRATOR_US_PHONE": "+12025550101",
    "TWILIO_SMS_HEADER": "Test Header ",
    "TWILIO_SMS_FOOTER": " Test Footer",
}
for _key, _value in _DEFAULT_ENV.items():
    os.environ.setdefault(_key, _value)

from studio_app.config import Config  # noqa: E402
from studio_app.models import (  # noqa: E402
    AppointmentModel,
    RoleModel,
    ServiceModel,
    SlotModel,
    UserModel,
    data_base,
)
from studio_app.repositories.user_repository import UserRepository  # noqa: E402
from studio_app.rout_handlers import book as book_handler  # noqa: E402
from studio_app.services.booking_service import Booking  # noqa: E402


@pytest.fixture()
def app():
    test_app = Flask(
        __name__,
        template_folder=os.path.join(
            os.path.dirname(__file__), "..", "studio_app", "templates"
        ),
    )
    test_app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        SECRET_KEY="test-secret-key",
        SECURITY_PASSWORD_SALT="test-password-salt",
        SECURITY_PASSWORD_HASH="bcrypt",
        SECURITY_PASSWORD_SINGLE_HASH=False,
        SECURITY_TRACKABLE=True,
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        RECAPTCHA_PUBLIC_KEY="test-public-key",
        RECAPTCHA_PRIVATE_KEY="test-private-key",
    )

    data_base.init_app(test_app)
    user_datastore = SQLAlchemyUserDatastore(data_base, UserModel, RoleModel)
    test_app.security = Security(test_app, user_datastore)

    @test_app.route("/book/", methods=["GET", "POST"])
    def book_appointment():
        return book_handler.book()

    @test_app.route("/confirmation-code", methods=["GET", "POST"])
    def sms_confirmation():
        return "confirmation-code"

    with test_app.app_context():
        data_base.create_all()
        for role_name in ("admin", "client", "tester"):
            data_base.session.add(RoleModel(name=role_name))
        data_base.session.add(
            ServiceModel(name="Manicure", description="Basic manicure", deleted=False)
        )
        data_base.session.commit()
        yield test_app
        data_base.session.remove()
        data_base.drop_all()


@pytest.fixture()
def open_slot(app):
    slot = SlotModel(
        date=datetime.date(2030, 5, 10),
        time=datetime.time(10, 30),
        opened=True,
        occupied=False,
    )
    data_base.session.add(slot)
    data_base.session.commit()
    return slot


def _create_user_with_role(
    email: str,
    password: str,
    name: str,
    tel: str | None,
    role_name: str | None = None,
    us_phone_number: str | None = None,
) -> UserModel:
    repo = UserRepository()
    user = repo.create_user(
        email=email,
        password=hash_password(password),
        name=name,
        tel=tel,
        us_phone_number=us_phone_number,
    )
    if role_name is not None:
        repo.add_role_to_user(user, role_name)
        data_base.session.commit()
    return user


def test_get_or_create_creates_new_regular_user(app):
    repo = UserRepository()
    phone = "+12025550110"

    user = repo.get_or_create_and_update_user_by_phone(phone)

    assert user is not None
    assert user.tel == phone
    assert user.email == f"{phone}@{Config.MAIL_DEFAULT_DOMAIN}"
    assert verify_password(Config.DEFAULT_PASSWORD, user.password)


def test_get_or_create_updates_existing_regular_user_by_phone(app):
    phone = "+12025550111"
    existing = _create_user_with_role(
        email="client@studio.test",
        password="ClientPassword123!",
        name="Client One",
        tel=phone,
        role_name="client",
    )
    repo = UserRepository()

    returned = repo.get_or_create_and_update_user_by_phone(phone)
    refreshed = repo.get_user_by_id(existing.id)

    assert returned.id == existing.id
    assert refreshed.email == f"{phone}@{Config.MAIL_DEFAULT_DOMAIN}"
    assert verify_password(Config.DEFAULT_PASSWORD, refreshed.password)


def test_get_or_create_updates_existing_regular_user_by_email(app):
    phone = "+12025550112"
    default_email = f"{phone}@{Config.MAIL_DEFAULT_DOMAIN}"
    existing = _create_user_with_role(
        email=default_email,
        password="ClientPassword123!",
        name="Client Two",
        tel=None,
        role_name="client",
    )
    repo = UserRepository()

    returned = repo.get_or_create_and_update_user_by_phone(phone)
    refreshed = repo.get_user_by_id(existing.id)

    assert returned.id == existing.id
    assert refreshed.tel == phone


def test_get_or_create_does_not_update_admin_matched_by_phone(app):
    admin_phone = "+12025550101"
    admin_email = "admin@studio.test"
    admin_password = "AdminOriginalPassword123!"
    admin_name = "Studio Admin"
    admin = _create_user_with_role(
        email=admin_email,
        password=admin_password,
        name=admin_name,
        tel=admin_phone,
        role_name="admin",
        us_phone_number=admin_phone,
    )
    original_password_hash = admin.password
    repo = UserRepository()

    returned = repo.get_or_create_and_update_user_by_phone(admin_phone)
    refreshed = repo.get_user_by_id(admin.id)

    assert returned.id == admin.id
    assert refreshed.email == admin_email
    assert refreshed.password == original_password_hash
    assert verify_password(admin_password, refreshed.password)
    assert refreshed.name == admin_name
    assert refreshed.tel == admin_phone
    assert refreshed.us_phone_number == admin_phone
    assert refreshed.has_role("admin")


def test_get_or_create_does_not_update_admin_matched_by_email(app):
    phone = "+12025550102"
    default_email = f"{phone}@{Config.MAIL_DEFAULT_DOMAIN}"
    admin_password = "AdminOriginalPassword123!"
    admin_name = "Email Matched Admin"
    admin = _create_user_with_role(
        email=default_email,
        password=admin_password,
        name=admin_name,
        tel=None,
        role_name="admin",
    )
    original_password_hash = admin.password
    repo = UserRepository()

    returned = repo.get_or_create_and_update_user_by_phone(phone)
    refreshed = repo.get_user_by_id(admin.id)

    assert returned.id == admin.id
    assert refreshed.email == default_email
    assert refreshed.password == original_password_hash
    assert refreshed.name == admin_name
    assert refreshed.tel is None
    assert refreshed.has_role("admin")


def test_booking_new_regular_user_creates_user_and_sets_name(app, open_slot):
    booking_dt = datetime.datetime.combine(open_slot.date, open_slot.time)
    phone = "+12025550120"

    with app.test_request_context("/book/"):
        booking = Booking(
            datetime=booking_dt,
            slot_id=open_slot.id,
            message="Please book manicure",
            client_phone=phone,
            client_name="Alice Regular",
            list_of_services=["Manicure"],
        )

    repo = UserRepository()
    user = repo.get_user_by_tel(phone)
    appointment = data_base.session.get(AppointmentModel, booking.appointment_id)

    assert user is not None
    assert user.name == "Alice Regular"
    assert user.email == f"{phone}@{Config.MAIL_DEFAULT_DOMAIN}"
    assert appointment is not None
    assert appointment.user_id == user.id
    assert booking.confirmation_code is not None


def test_booking_existing_regular_user_updates_name_and_creates_appointment(
    app, open_slot
):
    phone = "+12025550121"
    existing = _create_user_with_role(
        email="regular@studio.test",
        password="RegularPassword123!",
        name="Old Client Name",
        tel=phone,
        role_name="client",
    )
    booking_dt = datetime.datetime.combine(open_slot.date, open_slot.time)

    with app.test_request_context("/book/"):
        booking = Booking(
            datetime=booking_dt,
            slot_id=open_slot.id,
            message="Follow-up visit",
            client_phone=phone,
            client_name="Updated Client Name",
            list_of_services=["Manicure"],
        )

    repo = UserRepository()
    refreshed = repo.get_user_by_id(existing.id)
    appointment = data_base.session.get(AppointmentModel, booking.appointment_id)

    assert refreshed.name == "Updated Client Name"
    assert refreshed.email == f"{phone}@{Config.MAIL_DEFAULT_DOMAIN}"
    assert appointment is not None
    assert appointment.user_id == existing.id


def test_booking_with_admin_phone_does_not_overwrite_admin_fields(app, open_slot):
    admin_phone = "+12025550101"
    admin_email = "admin@studio.test"
    admin_password = "AdminOriginalPassword123!"
    admin_name = "Studio Admin"
    admin = _create_user_with_role(
        email=admin_email,
        password=admin_password,
        name=admin_name,
        tel=admin_phone,
        role_name="admin",
        us_phone_number=admin_phone,
    )
    original_password_hash = admin.password
    booking_dt = datetime.datetime.combine(open_slot.date, open_slot.time)

    with app.test_request_context("/book/"):
        booking = Booking(
            datetime=booking_dt,
            slot_id=open_slot.id,
            message="Admin test booking",
            client_phone=admin_phone,
            client_name="Temporary Booking Name",
            list_of_services=["Manicure"],
        )

    repo = UserRepository()
    refreshed = repo.get_user_by_id(admin.id)
    appointment = data_base.session.get(AppointmentModel, booking.appointment_id)

    assert refreshed.email == admin_email
    assert refreshed.password == original_password_hash
    assert verify_password(admin_password, refreshed.password)
    assert refreshed.name == admin_name
    assert refreshed.tel == admin_phone
    assert refreshed.us_phone_number == admin_phone
    assert refreshed.has_role("admin")
    assert appointment is not None
    assert appointment.user_id == admin.id
    assert booking.confirmation_code is not None


def test_booking_with_admin_default_email_does_not_overwrite_admin_fields(
    app, open_slot
):
    phone = "+12025550103"
    default_email = f"{phone}@{Config.MAIL_DEFAULT_DOMAIN}"
    admin_password = "AdminOriginalPassword123!"
    admin_name = "Email Matched Admin"
    admin = _create_user_with_role(
        email=default_email,
        password=admin_password,
        name=admin_name,
        tel=None,
        role_name="admin",
    )
    original_password_hash = admin.password
    booking_dt = datetime.datetime.combine(open_slot.date, open_slot.time)

    with app.test_request_context("/book/"):
        booking = Booking(
            datetime=booking_dt,
            slot_id=open_slot.id,
            message="Admin email-matched test booking",
            client_phone=phone,
            client_name="Overwritten Attempt",
            list_of_services=["Manicure"],
        )

    repo = UserRepository()
    refreshed = repo.get_user_by_id(admin.id)
    appointment = data_base.session.get(AppointmentModel, booking.appointment_id)

    assert refreshed.email == default_email
    assert refreshed.password == original_password_hash
    assert refreshed.name == admin_name
    assert refreshed.tel is None
    assert refreshed.has_role("admin")
    assert appointment is not None
    assert appointment.user_id == admin.id


def test_book_route_does_not_overwrite_admin_fields(app, open_slot):
    admin_phone = "+12025550101"
    admin_email = "admin@studio.test"
    admin_password = "AdminOriginalPassword123!"
    admin_name = "Studio Admin"
    admin = _create_user_with_role(
        email=admin_email,
        password=admin_password,
        name=admin_name,
        tel=admin_phone,
        role_name="admin",
        us_phone_number=admin_phone,
    )
    original_password_hash = admin.password

    client = app.test_client()
    with patch(
        "studio_app.rout_handlers.book.SmsVerification.send_code", return_value=None
    ) as mock_send:
        response = client.post(
            "/book/",
            data={
                "client_name": "Someone Else",
                "datetime-iso": "2030-05-10T10:30",
                "message-text": "Testing booking via route",
                "slot_id": str(open_slot.id),
                "full_phone": admin_phone,
                "phone": "2025550101",
                "terms_and_privacy_concern": "y",
                "service_selection": "Manicure",
            },
        )

    assert response.status_code == 302
    assert "/confirmation-code" in response.headers["Location"]
    mock_send.assert_called_once()

    repo = UserRepository()
    refreshed = repo.get_user_by_id(admin.id)
    assert refreshed.email == admin_email
    assert refreshed.password == original_password_hash
    assert verify_password(admin_password, refreshed.password)
    assert refreshed.name == admin_name
    assert refreshed.tel == admin_phone
    assert refreshed.has_role("admin")


def test_book_route_regular_user_creates_and_updates_name(app, open_slot):
    client_phone = "+12025550199"
    client = app.test_client()

    with patch(
        "studio_app.rout_handlers.book.SmsVerification.send_code", return_value=None
    ) as mock_send:
        response = client.post(
            "/book/",
            data={
                "client_name": "Jane Customer",
                "datetime-iso": "2030-05-10T10:30",
                "message-text": "Manicure please",
                "slot_id": str(open_slot.id),
                "full_phone": client_phone,
                "phone": "2025550199",
                "terms_and_privacy_concern": "y",
                "service_selection": "Manicure",
            },
        )

    assert response.status_code == 302
    assert "/confirmation-code" in response.headers["Location"]
    mock_send.assert_called_once()

    repo = UserRepository()
    created = repo.get_user_by_tel(client_phone)
    assert created is not None
    assert created.name == "Jane Customer"
    assert created.email == f"{client_phone}@{Config.MAIL_DEFAULT_DOMAIN}"


def test_booking_with_multi_role_admin_does_not_overwrite_fields(app, open_slot):
    admin_phone = "+12025550104"
    admin_email = "multi-role-admin@studio.test"
    admin_password = "MultiRoleAdminPassword123!"
    admin_name = "Multi Role Admin"
    admin = _create_user_with_role(
        email=admin_email,
        password=admin_password,
        name=admin_name,
        tel=admin_phone,
        role_name="client",
        us_phone_number=admin_phone,
    )
    repo = UserRepository()
    repo.add_role_to_user(admin, "admin")
    data_base.session.commit()
    original_password_hash = admin.password
    booking_dt = datetime.datetime.combine(open_slot.date, open_slot.time)

    with app.test_request_context("/book/"):
        booking = Booking(
            datetime=booking_dt,
            slot_id=open_slot.id,
            message="Multi-role admin booking",
            client_phone=admin_phone,
            client_name="Attempted Overwrite",
            list_of_services=["Manicure"],
        )

    refreshed = repo.get_user_by_id(admin.id)
    appointment = data_base.session.get(AppointmentModel, booking.appointment_id)

    assert refreshed.email == admin_email
    assert refreshed.password == original_password_hash
    assert verify_password(admin_password, refreshed.password)
    assert refreshed.name == admin_name
    assert refreshed.tel == admin_phone
    assert refreshed.has_role("admin")
    assert refreshed.has_role("client")
    assert appointment is not None
    assert appointment.user_id == admin.id


def test_direct_update_user_data_still_works_for_admin(app):
    admin = _create_user_with_role(
        email="admin@studio.test",
        password="AdminOriginalPassword123!",
        name="Studio Admin",
        tel="+12025550101",
        role_name="admin",
    )
    repo = UserRepository()

    repo.update_user_data(admin, email="updated-admin@studio.test", name="Updated Admin")
    refreshed = repo.get_user_by_id(admin.id)

    assert refreshed.email == "updated-admin@studio.test"
    assert refreshed.name == "Updated Admin"
