import typing
from uuid import UUID
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import AliasChoices, BaseModel, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from supabase import Client, create_client


class Settings(BaseSettings):
    supabase_url: str = Field(
        validation_alias=AliasChoices("SUPABASE_URL", "VITE_SUPABASE_URL")
    )
    supabase_anon_key: str = Field(
        validation_alias=AliasChoices("SUPABASE_ANON_KEY", "VITE_SUPABASE_ANON_KEY")
    )
    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[1] / ".env",
        extra="ignore",
    )


settings = Settings()  # type: ignore[call-arg]
supabase: Client = create_client(settings.supabase_url, settings.supabase_anon_key)
app = FastAPI(title="SMME Nexus API", version="1.0.0")


class AccountCredentials(BaseModel):
    email: str
    password: str = Field(min_length=8, max_length=128)


class ProfileInput(BaseModel):
    display_name: str = Field(min_length=2, max_length=120)
    account_type: str = Field(default="customer")

    @field_validator("account_type")
    @classmethod
    def validate_account_type(cls, value: str) -> str:
        allowed = {"customer", "business_owner", "service_provider", "partner"}
        if value not in allowed:
            raise ValueError("Unsupported account type")
        return value


class BusinessInput(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = Field(min_length=10, max_length=4000)
    category: str = Field(min_length=2, max_length=100)
    location: str = Field(min_length=2, max_length=160)
    contact_email: str | None = None
    phone: str | None = None
    is_published: bool = False


class ListingInput(BaseModel):
    title: str = Field(min_length=2, max_length=160)
    description: str = Field(min_length=10, max_length=4000)
    listing_type: str
    pricing_type: str
    price: float | None = Field(default=None, ge=0)
    is_published: bool = False

    @field_validator("listing_type")
    @classmethod
    def validate_listing_type(cls, value: str) -> str:
        if value not in {"product", "service"}:
            raise ValueError("Unsupported listing type")
        return value

    @field_validator("pricing_type")
    @classmethod
    def validate_pricing_type(cls, value: str) -> str:
        if value not in {"fixed", "starting_from", "quote"}:
            raise ValueError("Unsupported pricing type")
        return value

    def model_post_init(self, __context: typing.Any) -> None:
        if self.pricing_type == "quote" and self.price is not None:
            raise ValueError("Quote listings cannot include a price")
        if self.pricing_type != "quote" and self.price is None:
            raise ValueError("A price is required for this pricing type")


class PromotionInput(BaseModel):
    title: str = Field(min_length=2, max_length=160)
    description: str = Field(min_length=10, max_length=4000)
    promotional_price: float = Field(ge=0)
    points_required: int = Field(default=0, ge=0)
    listing_id: UUID | None = None
    starts_at: str | None = None
    ends_at: str | None = None
    is_published: bool = False


class EnquiryInput(BaseModel):
    business_id: UUID
    listing_id: UUID | None = None
    message: str = Field(min_length=1, max_length=4000)


class EnquiryUpdate(BaseModel):
    status: str
    response: str | None = Field(default=None, max_length=4000)

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str) -> str:
        if value not in {"new", "in_review", "responded", "closed", "cancelled"}:
            raise ValueError("Unsupported enquiry status")
        return value


class AuthenticatedUser:
    def __init__(self, user_id: str, access_token: str) -> None:
        self.id = user_id
        self.access_token = access_token


def database_client(access_token: str | None = None) -> Client:
    client = create_client(settings.supabase_url, settings.supabase_anon_key)
    if access_token:
        client.postgrest.auth(access_token)
    return client


def authorization_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    return token


def current_user(authorization: typing.Annotated[str | None, Header()] = None) -> AuthenticatedUser:
    token = authorization_token(authorization)
    try:
        response = supabase.auth.get_user(token)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token") from exc
    if not response or not response.user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token")
    return AuthenticatedUser(str(response.user.id), token)


def execute(operation: typing.Any, failure_message: str) -> typing.Any:
    try:
        response = operation.execute()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=failure_message) from exc
    if response.data is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=failure_message)
    return response.data


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "smme-nexus-api"}


@app.post("/auth/signup", status_code=status.HTTP_201_CREATED)
def sign_up(credentials: AccountCredentials) -> dict[str, typing.Any]:
    try:
        response = supabase.auth.sign_up({"email": credentials.email, "password": credentials.password})
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unable to create account") from exc
    if not response.user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unable to create account")
    return {"user": {"id": response.user.id, "email": response.user.email}, "session": response.session}


@app.post("/auth/login")
def log_in(credentials: AccountCredentials) -> dict[str, typing.Any]:
    try:
        response = supabase.auth.sign_in_with_password({"email": credentials.email, "password": credentials.password})
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password") from exc
    if not response.user or not response.session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    return {"user": {"id": response.user.id, "email": response.user.email}, "session": response.session}


@app.get("/me")
def get_profile(user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    return execute(client.table("profiles").select("id, display_name, account_type, created_at, updated_at").eq("id", user.id).maybe_single(), "Unable to load profile")


@app.put("/me")
def save_profile(profile: ProfileInput, user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    payload = {"id": user.id, **profile.model_dump(mode="json")}
    return execute(client.table("profiles").upsert(payload).select().single(), "Unable to save profile")


@app.get("/businesses")
def list_businesses(
    category: str | None = Query(default=None, max_length=100),
    location: str | None = Query(default=None, max_length=160),
    search: str | None = Query(default=None, max_length=160),
) -> typing.Any:
    query = supabase.table("businesses").select("id, name, description, category, location, contact_email, phone, created_at").eq("is_published", True).order("created_at", desc=True)
    if category:
        query = query.ilike("category", f"%{category}%")
    if location:
        query = query.ilike("location", f"%{location}%")
    if search:
        query = query.or_(f"name.ilike.%{search}%,description.ilike.%{search}%")
    return execute(query, "Unable to load businesses")


@app.post("/businesses", status_code=status.HTTP_201_CREATED)
def create_business(business: BusinessInput, user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    return execute(client.table("businesses").insert(business.model_dump()).select().single(), "Unable to create business")


@app.get("/businesses/{business_id}/listings")
def list_business_listings(business_id: UUID) -> typing.Any:
    query = supabase.table("listings").select("id, business_id, title, description, listing_type, pricing_type, price, currency, created_at").eq("business_id", business_id).eq("is_published", True).order("created_at", desc=True)
    return execute(query, "Unable to load listings")


@app.post("/businesses/{business_id}/listings", status_code=status.HTTP_201_CREATED)
def create_listing(business_id: UUID, listing: ListingInput, user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    payload = {"business_id": str(business_id), **listing.model_dump(mode="json")}
    return execute(client.table("listings").insert(payload).select().single(), "Unable to create listing")


@app.get("/promotions")
def list_promotions() -> typing.Any:
    query = supabase.table("promotions").select("id, business_id, listing_id, title, description, promotional_price, points_required, starts_at, ends_at, created_at").eq("is_published", True).order("created_at", desc=True)
    return execute(query, "Unable to load promotions")


@app.post("/businesses/{business_id}/promotions", status_code=status.HTTP_201_CREATED)
def create_promotion(business_id: UUID, promotion: PromotionInput, user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    payload = {"business_id": str(business_id), **promotion.model_dump(mode="json")}
    return execute(client.table("promotions").insert(payload).select().single(), "Unable to create promotion")


@app.post("/enquiries", status_code=status.HTTP_201_CREATED)
def create_enquiry(enquiry: EnquiryInput, user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    payload = {"customer_id": user.id, **enquiry.model_dump(mode="json")}
    return execute(client.table("enquiries").insert(payload).select().single(), "Unable to send enquiry")


@app.get("/enquiries")
def list_enquiries(user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    query = client.table("enquiries").select("id, customer_id, business_id, listing_id, message, status, response, created_at, updated_at").order("created_at", desc=True)
    return execute(query, "Unable to load enquiries")


@app.patch("/enquiries/{enquiry_id}")
def update_enquiry(enquiry_id: UUID, update: EnquiryUpdate, user: typing.Annotated[AuthenticatedUser, Depends(current_user)]) -> typing.Any:
    client = database_client(user.access_token)
    return execute(
        client.table("enquiries")
        .update(update.model_dump(mode="json"))
        .eq("id", str(enquiry_id))
        .select()
        .single(),
        "Unable to update enquiry",
    )
