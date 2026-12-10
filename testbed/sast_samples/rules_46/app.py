"""Intentionally insecure (academic SAST target, improvement 4.6)."""
import jwt
from lxml import etree
from rest_framework import serializers


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = object
        fields = "__all__"                                         # VULN: mass assignment


def parse_upload(blob):
    parser = etree.XMLParser(resolve_entities=True)                # VULN: XXE
    return etree.fromstring(blob, parser)


def read_claims(token):
    return jwt.decode(token, options={"verify_signature": False})  # VULN: JWT unverified


def read_claims_legacy(token):
    return jwt.decode(token, verify=False)                         # VULN: JWT unverified


def create_user(request, User):
    return User.objects.create(**request.POST.dict())              # VULN: mass assignment


def cors(request, response):
    response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")  # VULN: CORS reflected origin
    return response
