"""WTForms for the admin UI. Field validators call validators.py so rules live in one place."""
from __future__ import annotations

from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp, ValidationError

from ..security import MIN_PASSWORD_LENGTH

USERNAME_RE = r"^[A-Za-z0-9_.-]{3,64}$"


class SetupForm(FlaskForm):
    setup_token = StringField("Setup token", validators=[DataRequired()])
    username = StringField("Admin username", validators=[
        DataRequired(), Regexp(USERNAME_RE, message="3–64 letters, digits, dot, dash or underscore.")])
    password = PasswordField("Password", validators=[
        DataRequired(), Length(min=MIN_PASSWORD_LENGTH, max=1024,
                               message="Use at least %d characters." % MIN_PASSWORD_LENGTH)])
    confirm = PasswordField("Confirm password", validators=[
        DataRequired(), EqualTo("password", message="The passwords don't match.")])

    def validate_password(self, field):
        if field.data and field.data.lower() == (self.username.data or "").lower():
            raise ValidationError("The password must not be the username.")


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(max=64)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=1024)])


class TotpForm(FlaskForm):
    code = StringField("6-digit code", validators=[DataRequired(), Length(min=6, max=7)])
