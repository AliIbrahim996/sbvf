"""Safe twins of app.py: none of these lines may be reported."""
import jwt
from lxml import etree
from rest_framework import serializers


class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = object
        fields = ["name", "email"]


def parse_upload_safe(blob):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(blob, parser)


def read_claims_safe(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])


def create_user_safe(request, User):
    return User.objects.create(name=request.POST.get("name"))


def cors_safe(response):
    response.headers["Access-Control-Allow-Origin"] = "https://app.example.com"
    return response
