"""Private avatar transport for restricted onboarding and active Client/Admin sessions."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, File, Form, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse, ProfileAvatarView
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.core.config import Settings
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.profiles.avatar_service import (
    ProfileAvatarContent,
    delete_profile_avatar,
    read_profile_avatar,
    read_profile_avatar_revision,
    read_profile_avatar_source,
    save_profile_avatar,
)
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES
from uvse_api.integrations.private_storage.profile_avatar_cipher import ProfileAvatarCipher

router = APIRouter(
    tags=["Profile avatars"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 413, 422, 429, 503)},
)


class ProfileAvatarDeleteView(Contract):
    version: int


def _cipher(settings: Settings) -> ProfileAvatarCipher:
    key = settings.profile_avatar_encryption_key
    if key is None:
        raise JourneyError("private_storage_configuration_required", 503)
    try:
        return ProfileAvatarCipher(key)
    except ValueError:
        raise JourneyError("private_storage_configuration_required", 503) from None


def _avatar_response(image: ProfileAvatarContent) -> Response:
    return Response(
        content=image.content,
        media_type=image.media_type,
        headers={
            "Cache-Control": "private, no-store",
            "Content-Disposition": "inline",
            "X-Content-Type-Options": "nosniff",
        },
    )


async def _read_upload(request: Request, image: UploadFile) -> bytes | JSONResponse:
    content = await image.read(MAX_DOCUMENT_BYTES + 1)
    await image.close()
    if not content or len(content) > MAX_DOCUMENT_BYTES:
        return error_response(request, JourneyError("profile_avatar_invalid", 413))
    return content


def _onboarding_actor(workflow: Workflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience)
    workflow.budget("profile_avatar", str(actor.user_id), limit=20)
    return actor


def _business_actor(workflow: CompletionWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    workflow.session_view(actor)
    workflow.budget("profile_avatar", str(actor.user_id), limit=20)
    return actor


def _business_avatar_revision(
    request: Request, audience: Audience
) -> ProfileAvatarDeleteView | JSONResponse:
    def run(session: Session) -> ProfileAvatarDeleteView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("profile_avatar", str(actor.user_id), limit=20)

        def read_revision() -> ProfileAvatarDeleteView:
            revision = read_profile_avatar_revision(session, actor=actor)
            workflow.session_view(actor)
            return ProfileAvatarDeleteView(version=revision)

        return command(request, session, read_revision)

    return execute(request, run)


def _get_avatar(
    request: Request,
    audience: Audience,
    avatar_id: UUID,
    *,
    source: bool,
    business: bool,
) -> Response | JSONResponse:
    def run(session: Session) -> Response | JSONResponse:
        workflow: Workflow
        if business:
            workflow = CompletionWorkflow(session, request)
            actor = _business_actor(workflow, audience)
        else:
            workflow = Workflow(session, request)
            actor = _onboarding_actor(workflow, audience)
        getter = read_profile_avatar_source if source else read_profile_avatar
        return command(
            request,
            session,
            lambda: _avatar_response(
                getter(
                    session,
                    actor=actor,
                    avatar_id=avatar_id,
                    cipher=_cipher(workflow.settings),
                )
            ),
        )

    return execute(request, run)


async def _put_avatar(
    request: Request,
    audience: Audience,
    image: UploadFile,
    expected_revision: int,
    *,
    business: bool,
) -> ProfileAvatarView | JSONResponse:
    content = await _read_upload(request, image)
    if isinstance(content, JSONResponse):
        return content

    def run(session: Session) -> ProfileAvatarView | JSONResponse:
        workflow: Workflow
        if business:
            workflow = CompletionWorkflow(session, request)
            actor = _business_actor(workflow, audience)
        else:
            workflow = Workflow(session, request)
            actor = _onboarding_actor(workflow, audience)
        return command(
            request,
            session,
            lambda: ProfileAvatarView.model_validate(
                save_profile_avatar(
                    session,
                    actor=actor,
                    content=content,
                    content_type=image.content_type or "",
                    expected_revision=expected_revision,
                    request_id=workflow.request_id,
                    cipher=_cipher(workflow.settings),
                )
            ),
        )

    return execute(request, run)


def _delete_avatar(
    request: Request,
    audience: Audience,
    expected_revision: int,
    *,
    business: bool,
) -> ProfileAvatarDeleteView | JSONResponse:
    def run(session: Session) -> ProfileAvatarDeleteView | JSONResponse:
        workflow: Workflow
        if business:
            workflow = CompletionWorkflow(session, request)
            actor = _business_actor(workflow, audience)
        else:
            workflow = Workflow(session, request)
            actor = _onboarding_actor(workflow, audience)
        return command(
            request,
            session,
            lambda: ProfileAvatarDeleteView(
                version=delete_profile_avatar(
                    session,
                    actor=actor,
                    expected_revision=expected_revision,
                    request_id=workflow.request_id,
                )
            ),
        )

    return execute(request, run)


@router.put("/onboarding/{audience}/profile/avatar", response_model=ProfileAvatarView)
async def put_onboarding_avatar(
    audience: Audience,
    request: Request,
    image: Annotated[UploadFile, File()],
    expected_revision: Annotated[int, Form(ge=0)],
) -> ProfileAvatarView | JSONResponse:
    return await _put_avatar(request, audience, image, expected_revision, business=False)


@router.delete("/onboarding/{audience}/profile/avatar", response_model=ProfileAvatarDeleteView)
def delete_onboarding_avatar(
    audience: Audience,
    request: Request,
    expected_revision: Annotated[int, Query(ge=1)],
) -> ProfileAvatarDeleteView | JSONResponse:
    return _delete_avatar(request, audience, expected_revision, business=False)


@router.get(
    "/onboarding/{audience}/profile/avatar/{avatar_id}",
    response_class=Response,
    response_model=None,
)
def get_onboarding_avatar(
    audience: Audience, avatar_id: UUID, request: Request
) -> Response | JSONResponse:
    return _get_avatar(request, audience, avatar_id, source=False, business=False)


@router.get(
    "/onboarding/{audience}/profile/avatar/{avatar_id}/source",
    response_class=Response,
    response_model=None,
)
def get_onboarding_avatar_source(
    audience: Audience, avatar_id: UUID, request: Request
) -> Response | JSONResponse:
    return _get_avatar(request, audience, avatar_id, source=True, business=False)


@router.get("/client/profile/avatar", response_model=ProfileAvatarDeleteView)
def get_client_avatar_revision(request: Request) -> ProfileAvatarDeleteView | JSONResponse:
    return _business_avatar_revision(request, Audience.CLIENT)


@router.put("/client/profile/avatar", response_model=ProfileAvatarView)
async def put_client_avatar(
    request: Request,
    image: Annotated[UploadFile, File()],
    expected_revision: Annotated[int, Form(ge=0)],
) -> ProfileAvatarView | JSONResponse:
    return await _put_avatar(request, Audience.CLIENT, image, expected_revision, business=True)


@router.delete("/client/profile/avatar", response_model=ProfileAvatarDeleteView)
def delete_client_avatar(
    request: Request,
    expected_revision: Annotated[int, Query(ge=1)],
) -> ProfileAvatarDeleteView | JSONResponse:
    return _delete_avatar(request, Audience.CLIENT, expected_revision, business=True)


@router.get("/client/profile/avatar/{avatar_id}", response_class=Response, response_model=None)
def get_client_avatar(avatar_id: UUID, request: Request) -> Response | JSONResponse:
    return _get_avatar(request, Audience.CLIENT, avatar_id, source=False, business=True)


@router.get(
    "/client/profile/avatar/{avatar_id}/source", response_class=Response, response_model=None
)
def get_client_avatar_source(avatar_id: UUID, request: Request) -> Response | JSONResponse:
    return _get_avatar(request, Audience.CLIENT, avatar_id, source=True, business=True)


@router.get("/admin/profile/avatar", response_model=ProfileAvatarDeleteView)
def get_admin_avatar_revision(request: Request) -> ProfileAvatarDeleteView | JSONResponse:
    return _business_avatar_revision(request, Audience.ADMIN)


@router.put("/admin/profile/avatar", response_model=ProfileAvatarView)
async def put_admin_avatar(
    request: Request,
    image: Annotated[UploadFile, File()],
    expected_revision: Annotated[int, Form(ge=0)],
) -> ProfileAvatarView | JSONResponse:
    return await _put_avatar(request, Audience.ADMIN, image, expected_revision, business=True)


@router.delete("/admin/profile/avatar", response_model=ProfileAvatarDeleteView)
def delete_admin_avatar(
    request: Request,
    expected_revision: Annotated[int, Query(ge=1)],
) -> ProfileAvatarDeleteView | JSONResponse:
    return _delete_avatar(request, Audience.ADMIN, expected_revision, business=True)


@router.get("/admin/profile/avatar/{avatar_id}", response_class=Response, response_model=None)
def get_admin_avatar(avatar_id: UUID, request: Request) -> Response | JSONResponse:
    return _get_avatar(request, Audience.ADMIN, avatar_id, source=False, business=True)


@router.get(
    "/admin/profile/avatar/{avatar_id}/source", response_class=Response, response_model=None
)
def get_admin_avatar_source(avatar_id: UUID, request: Request) -> Response | JSONResponse:
    return _get_avatar(request, Audience.ADMIN, avatar_id, source=True, business=True)
