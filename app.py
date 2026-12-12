
import os
import re
import hmac
import json
import time
import base64
import secrets
import hashlib
import logging
from urllib.parse import urlencode

import requests
import streamlit as st
from groq import Groq


# ============================================================
# 1. APPLICATION CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="LinkedIn Post Agent",
    page_icon="✍️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

APP_NAME = "LinkedIn Post Agent"

LINKEDIN_AUTH_URL = (
    "https://www.linkedin.com/oauth/v2/authorization"
)

LINKEDIN_TOKEN_URL = (
    "https://www.linkedin.com/oauth/v2/accessToken"
)

LINKEDIN_USERINFO_URL = (
    "https://api.linkedin.com/v2/userinfo"
)

LINKEDIN_POST_URL = (
    "https://api.linkedin.com/rest/posts"
)

LINKEDIN_VERSION = "202606"

MAX_POST_LENGTH = 2950
OAUTH_STATE_LIFETIME = 600

GROQ_MODEL = "openai/gpt-oss-120b"

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)


# ============================================================
# 2. SECRET MANAGEMENT
# ============================================================

def get_secret(name):
    """
    Read secrets from Streamlit Secrets first.
    Fall back to environment variables.

    Remove non-ASCII characters to avoid HTTP header
    encoding problems.
    """

    value = None

    try:
        value = st.secrets.get(name)
    except Exception:
        value = None

    if not value:
        value = os.environ.get(name)

    if value is None:
        return ""

    return "".join(
        char for char in str(value)
        if ord(char) < 128
    ).strip()


GROQ_API_KEY = get_secret("GROQ_API_KEY")

LINKEDIN_CLIENT_ID = get_secret(
    "LINKEDIN_CLIENT_ID"
)

LINKEDIN_CLIENT_SECRET = get_secret(
    "LINKEDIN_CLIENT_SECRET"
)

LINKEDIN_REDIRECT_URI = get_secret(
    "LINKEDIN_REDIRECT_URI"
)


def validate_configuration():

    required = {
        "GROQ_API_KEY": GROQ_API_KEY,
        "LINKEDIN_CLIENT_ID": LINKEDIN_CLIENT_ID,
        "LINKEDIN_CLIENT_SECRET": LINKEDIN_CLIENT_SECRET,
        "LINKEDIN_REDIRECT_URI": LINKEDIN_REDIRECT_URI,
    }

    missing = [
        name
        for name, value in required.items()
        if not value
    ]

    if missing:

        logger.error(
            "Missing application configuration: %s",
            ", ".join(missing)
        )

        st.error(
            "Application configuration is incomplete. "
            "Please check your Streamlit Secrets."
        )

        return False

    return True


# ============================================================
# 3. SESSION STATE INITIALIZATION
# ============================================================

DEFAULT_SESSION = {
    "linkedin_token": None,
    "linkedin_name": None,
    "linkedin_sub": None,
    "linkedin_author": None,
    "post_draft": "",
    "publish_results": [],
    "publish_error": None,
    "draft_topic": "",
}

for key, value in DEFAULT_SESSION.items():

    if key not in st.session_state:
        st.session_state[key] = value


# ============================================================
# 4. HTTP RESPONSE HANDLING
# ============================================================

def check_response(response, operation):
    """
    Check HTTP responses and provide detailed errors.
    """

    if not response.ok:

        raise RuntimeError(
            f"{operation} failed.\n\n"
            f"HTTP Status Code: {response.status_code}\n\n"
            f"Response Body:\n{response.text}"
        )

    return response


# ============================================================
# 5. SECURE SIGNED OAUTH STATE
# ============================================================

def create_oauth_state():
    """
    Generate a cryptographically signed OAuth state.

    The signature is verified independently of Streamlit
    session state, so an OAuth redirect does not depend
    on the original Streamlit session surviving.
    """

    payload = {
        "nonce": secrets.token_urlsafe(32),
        "timestamp": int(time.time()),
    }

    payload_bytes = json.dumps(
        payload,
        separators=(",", ":")
    ).encode("utf-8")

    encoded_payload = (
        base64.urlsafe_b64encode(payload_bytes)
        .decode("ascii")
        .rstrip("=")
    )

    signature = hmac.new(
        LINKEDIN_CLIENT_SECRET.encode("ascii"),
        encoded_payload.encode("ascii"),
        hashlib.sha256
    ).hexdigest()

    return f"{encoded_payload}.{signature}"


def verify_oauth_state(received_state):
    """
    Verify the OAuth state signature and expiration.

    State expires after 10 minutes.
    """

    try:

        encoded_payload, received_signature = (
            received_state.split(".", 1)
        )

        expected_signature = hmac.new(
            LINKEDIN_CLIENT_SECRET.encode("ascii"),
            encoded_payload.encode("ascii"),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            expected_signature,
            received_signature
        ):
            return False

        padded_payload = encoded_payload + (
            "=" * (-len(encoded_payload) % 4)
        )

        payload_bytes = base64.urlsafe_b64decode(
            padded_payload
        )

        payload = json.loads(payload_bytes)

        timestamp = payload.get("timestamp")

        nonce = payload.get("nonce")

        if not isinstance(timestamp, int):
            return False

        if not nonce:
            return False

        current_time = int(time.time())

        if current_time - timestamp > OAUTH_STATE_LIFETIME:
            return False

        if timestamp > current_time + 30:
            return False

        return True

    except Exception:

        logger.warning(
            "OAuth state validation failed."
        )

        return False


def get_linkedin_authorization_url():

    state = create_oauth_state()

    params = {
        "response_type": "code",
        "client_id": LINKEDIN_CLIENT_ID,
        "redirect_uri": LINKEDIN_REDIRECT_URI,
        "scope": "openid profile w_member_social",
        "state": state,
    }

    return (
        LINKEDIN_AUTH_URL
        + "?"
        + urlencode(params)
    )


# ============================================================
# 6. LINKEDIN TOKEN EXCHANGE
# ============================================================

def exchange_authorization_code(code):

    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": LINKEDIN_REDIRECT_URI,
        "client_id": LINKEDIN_CLIENT_ID,
        "client_secret": LINKEDIN_CLIENT_SECRET,
    }

    headers = {
        "Content-Type": (
            "application/x-www-form-urlencoded"
        ),
    }

    response = requests.post(
        LINKEDIN_TOKEN_URL,
        data=payload,
        headers=headers,
        timeout=30,
    )

    check_response(
        response,
        "LinkedIn authorization code exchange"
    )

    token_data = response.json()

    access_token = token_data.get(
        "access_token"
    )

    if not access_token:

        raise RuntimeError(
            "LinkedIn did not return an access token."
        )

    return access_token


# ============================================================
# 7. GET LINKEDIN USER INFORMATION
# ============================================================

def get_linkedin_user(access_token):

    headers = {
        "Authorization": f"Bearer {access_token}",
    }

    response = requests.get(
        LINKEDIN_USERINFO_URL,
        headers=headers,
        timeout=30,
    )

    check_response(
        response,
        "LinkedIn user information request"
    )

    user_data = response.json()

    sub = user_data.get("sub")

    name = user_data.get("name")

    if not sub:

        raise RuntimeError(
            "LinkedIn did not return the user's subject ID."
        )

    if not name:

        name = (
            user_data.get("given_name", "")
            + " "
            + user_data.get("family_name", "")
        ).strip()

    if not name:
        name = "LinkedIn Member"

    return str(sub), str(name)


# ============================================================
# 8. HANDLE LINKEDIN OAUTH CALLBACK
# ============================================================

def handle_oauth_callback():

    code = st.query_params.get("code")

    returned_state = st.query_params.get("state")

    oauth_error = st.query_params.get("error")

    # Handle LinkedIn authorization errors.
    if oauth_error:

        description = st.query_params.get(
            "error_description",
            "Authorization was unsuccessful."
        )

        st.query_params.clear()

        st.error(
            f"LinkedIn authorization error: {description}"
        )

        return

    # No authorization code means no callback.
    if not code:
        return

    # Validate returned OAuth state.
    if not returned_state or not verify_oauth_state(
        str(returned_state)
    ):

        st.query_params.clear()

        st.error(
            "OAuth state verification failed or expired. "
            "Please connect your LinkedIn account again."
        )

        return

    # Exchange code and retrieve user information.
    try:

        with st.spinner(
            "Connecting your LinkedIn account..."
        ):

            access_token = exchange_authorization_code(
                str(code)
            )

            sub, name = get_linkedin_user(
                access_token
            )

            author_urn = (
                f"urn:li:person:{sub}"
            )

            # Save authentication information.
            st.session_state.linkedin_token = (
                access_token
            )

            st.session_state.linkedin_sub = sub

            st.session_state.linkedin_name = name

            st.session_state.linkedin_author = (
                author_urn
            )

            # Clear OAuth parameters from the URL.
            st.query_params.clear()

            st.success(
                f"Successfully connected as {name}!"
            )

            st.rerun()

    except Exception as error:

        logger.exception(
            "LinkedIn OAuth callback failed."
        )

        st.query_params.clear()

        st.error(
            "LinkedIn connection failed:\n\n"
            f"{str(error)}"
        )


# ============================================================
# 9. DISCONNECT LINKEDIN
# ============================================================

def disconnect_linkedin():

    st.session_state.linkedin_token = None

    st.session_state.linkedin_name = None

    st.session_state.linkedin_sub = None

    st.session_state.linkedin_author = None

    st.session_state.post_draft = ""

    st.session_state.publish_results = []

    st.session_state.publish_error = None

    st.session_state.draft_topic = ""

    st.session_state.pop(
        "draft_editor",
        None
    )

    st.rerun()


# ============================================================
# 10. UNICODE FORMATTING ENGINE
# ============================================================

def unicode_convert(text, style):
    """
    Convert ASCII letters and numbers into Unicode
    Mathematical Sans-Serif formatting.
    """

    styles = {

        "bold": {
            "upper": 0x1D5D4,
            "lower": 0x1D5EE,
            "digit": 0x1D7EC,
        },

        "italic": {
            "upper": 0x1D608,
            "lower": 0x1D622,
            "digit": None,
        },

        "bold_italic": {
            "upper": 0x1D63C,
            "lower": 0x1D656,
            "digit": None,
        },
    }

    mapping = styles[style]

    converted = []

    for char in text:

        if "A" <= char <= "Z":

            converted.append(
                chr(
                    mapping["upper"]
                    + ord(char)
                    - ord("A")
                )
            )

        elif "a" <= char <= "z":

            converted.append(
                chr(
                    mapping["lower"]
                    + ord(char)
                    - ord("a")
                )
            )

        elif (
            "0" <= char <= "9"
            and mapping["digit"] is not None
        ):

            converted.append(
                chr(
                    mapping["digit"]
                    + ord(char)
                    - ord("0")
                )
            )

        else:

            converted.append(char)

    return "".join(converted)


def format_for_linkedin(text):

    if not text:
        return ""

    # --------------------------------------------------------
    # Remove code fences.
    # --------------------------------------------------------

    text = re.sub(
        r"```[a-zA-Z0-9_+-]*\s*",
        "",
        text
    )

    text = text.replace("```", "")

    # --------------------------------------------------------
    # Remove horizontal rules.
    # --------------------------------------------------------

    text = re.sub(
        r"(?m)^\s*(?:-{3,}|\*{3,}|_{3,})\s*$",
        "",
        text
    )

    # --------------------------------------------------------
    # Convert Markdown headings into Unicode bold.
    # --------------------------------------------------------

    text = re.sub(
        r"(?m)^\s{0,3}#{1,6}\s+(.+?)\s*$",
        lambda m: unicode_convert(
            m.group(1),
            "bold"
        ),
        text
    )

    # --------------------------------------------------------
    # Convert Markdown bullets into LinkedIn bullets.
    # --------------------------------------------------------

    text = re.sub(
        r"(?m)^\s*[-*+]\s+",
        "• ",
        text
    )

    # --------------------------------------------------------
    # Bold italic: ***text***
    # --------------------------------------------------------

    text = re.sub(
        r"\*\*\*(.+?)\*\*\*",
        lambda m: unicode_convert(
            m.group(1),
            "bold_italic"
        ),
        text,
        flags=re.DOTALL
    )

    # --------------------------------------------------------
    # Bold: **text**
    # --------------------------------------------------------

    text = re.sub(
        r"\*\*(.+?)\*\*",
        lambda m: unicode_convert(
            m.group(1),
            "bold"
        ),
        text,
        flags=re.DOTALL
    )

    # --------------------------------------------------------
    # Bold: __text__
    # --------------------------------------------------------

    text = re.sub(
        r"__(.+?)__",
        lambda m: unicode_convert(
            m.group(1),
            "bold"
        ),
        text,
        flags=re.DOTALL
    )

    # --------------------------------------------------------
    # Protect URLs before slash highlighting.
    # --------------------------------------------------------

    urls = []

    def protect_url(match):

        urls.append(match.group(0))

        return f"URLPLACEHOLDER{len(urls) - 1}TOKEN"

    text = re.sub(
        r"https?://[^\s<>()]+",
        protect_url,
        text,
        flags=re.IGNORECASE
    )

    # --------------------------------------------------------
    # Highlight: //text//
    # --------------------------------------------------------

    text = re.sub(
        r"//(.+?)//",
        lambda m: unicode_convert(
            m.group(1),
            "bold"
        ),
        text,
        flags=re.DOTALL
    )

    # --------------------------------------------------------
    # Italic: *text*
    # --------------------------------------------------------

    text = re.sub(
        r"(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)",
        lambda m: unicode_convert(
            m.group(1),
            "italic"
        ),
        text,
        flags=re.DOTALL
    )

    # --------------------------------------------------------
    # Italic: _text_
    # --------------------------------------------------------

    text = re.sub(
        r"(?<!_)_(?!_)(.+?)(?<!_)_(?!_)",
        lambda m: unicode_convert(
            m.group(1),
            "italic"
        ),
        text,
        flags=re.DOTALL
    )

    # --------------------------------------------------------
    # Restore protected URLs.
    # --------------------------------------------------------

    for index, url in enumerate(urls):

        text = text.replace(
            f"URLPLACEHOLDER{index}TOKEN",
            url
        )

    # --------------------------------------------------------
    # Clean excessive blank lines.
    # --------------------------------------------------------

    text = re.sub(
        r"\n[ \t]*\n(?:[ \t]*\n)+",
        "\n\n",
        text
    )

    return text.strip()


# ============================================================
# 11. GROQ AI CONTENT GENERATION
# ============================================================

SYSTEM_PROMPT = """
You are an expert LinkedIn content strategist,
LinkedIn SEO specialist, and inbound lead-generation
copywriter.

Your job is to create engaging, valuable LinkedIn posts
that attract the right audience, establish credibility,
and encourage meaningful conversations.

CONTENT REQUIREMENTS:

1. Start with a powerful two-line hook.
2. Naturally include relevant industry keywords.
3. Make the first two lines interesting and compelling.
4. Address a real problem, opportunity, or insight.
5. Provide practical and actionable information.
6. Use short paragraphs for readability.
7. Use bullet points and numbered lists where appropriate.
8. Avoid unnecessary technical jargon.
9. Maintain a professional but conversational tone.
10. Avoid generic motivational statements.
11. Finish with a low-friction CTA.
12. Encourage readers to comment, share experiences,
    or send a direct message.
13. Include 3-5 relevant hashtags.
14. Never invent statistics or research.
15. Avoid exaggerated claims.
16. Do not explain how you generated the post.

FORMATTING:

Use Markdown-like formatting.

For important text, use **bold**.
For secondary emphasis, use *italic*.
For section headings, use # Heading.
For lists, use - bullet points.
For highlighted phrases, use //highlighted text//.

Return ONLY the finished LinkedIn post.
"""


def generate_linkedin_post(topic):

    if not GROQ_API_KEY:

        raise RuntimeError(
            "Groq API key is missing."
        )

    client = Groq(
        api_key=GROQ_API_KEY
    )

    completion = client.chat.completions.create(

        model=GROQ_MODEL,

        messages=[
            {
                "role": "system",
                "content": SYSTEM_PROMPT,
            },

            {
                "role": "user",
                "content": (
                    "Create a professional, engaging "
                    "LinkedIn post about this topic:\n\n"
                    f"{topic}"
                ),
            },
        ],

        temperature=0.7,

        max_completion_tokens=2500,

        reasoning_effort="medium",

    )

    generated_text = (
        completion.choices[0].message.content
    )

    if not generated_text:

        raise RuntimeError(
            "Groq returned an empty response."
        )

    # Format immediately after generation.
    return format_for_linkedin(
        generated_text
    )


# ============================================================
# 12. LONG POST SPLITTING ENGINE
# ============================================================

def split_into_linkedin_chunks(
    text,
    max_chars=MAX_POST_LENGTH
):
    """
    Split long content into independent LinkedIn posts.

    Prefer paragraph and sentence boundaries.
    Fall back to word boundaries when necessary.

    Number each post as (1/N), (2/N), etc.
    """

    text = text.strip()

    if not text:
        return []

    # Posts within the configured limit remain single posts.
    if len(text) <= max_chars:
        return [text]

    content_limit = max_chars - 50

    paragraphs = re.split(
        r"\n\s*\n",
        text
    )

    segments = []

    def split_long_paragraph(paragraph):

        sentences = re.split(
            r"(?<=[.!?])\s+",
            paragraph.strip()
        )

        pieces = []

        current = ""

        for sentence in sentences:

            sentence = sentence.strip()

            if not sentence:
                continue

            if len(sentence) > content_limit:

                if current:

                    pieces.append(current)

                    current = ""

                words = sentence.split()

                word_part = ""

                for word in words:

                    candidate = (
                        word_part + " " + word
                    ).strip()

                    if len(candidate) <= content_limit:

                        word_part = candidate

                    else:

                        if word_part:

                            pieces.append(word_part)

                        while len(word) > content_limit:

                            pieces.append(
                                word[:content_limit]
                            )

                            word = word[content_limit:]

                        word_part = word

                if word_part:

                    pieces.append(word_part)

                continue

            candidate = (
                current + " " + sentence
            ).strip()

            if len(candidate) <= content_limit:

                current = candidate

            else:

                if current:

                    pieces.append(current)

                current = sentence

        if current:

            pieces.append(current)

        return pieces

    # Break paragraphs into manageable segments.
    for paragraph in paragraphs:

        paragraph = paragraph.strip()

        if not paragraph:
            continue

        if len(paragraph) <= content_limit:

            segments.append(paragraph)

        else:

            segments.extend(
                split_long_paragraph(paragraph)
            )

    # Combine segments into chunks.
    chunks = []

    current_chunk = ""

    for segment in segments:

        candidate = (
            current_chunk + "\n\n" + segment
        ).strip()

        if len(candidate) <= content_limit:

            current_chunk = candidate

        else:

            if current_chunk:

                chunks.append(current_chunk)

            current_chunk = segment

    if current_chunk:

        chunks.append(current_chunk)

    total = len(chunks)

    numbered_chunks = []

    for index, chunk in enumerate(
        chunks,
        start=1
    ):

        label = f"({index}/{total})\n\n"

        numbered = label + chunk

        if len(numbered) > max_chars:

            raise RuntimeError(
                "A LinkedIn chunk exceeds "
                "the configured character limit."
            )

        numbered_chunks.append(numbered)

    return numbered_chunks


# ============================================================
# 13. LINKEDIN SINGLE POST PUBLISHING
# ============================================================

def publish_single_post(text):

    access_token = (
        st.session_state.linkedin_token
    )

    author = (
        st.session_state.linkedin_author
    )

    if not access_token or not author:

        raise RuntimeError(
            "Please connect your LinkedIn account first."
        )

    headers = {

        "Authorization": (
            f"Bearer {access_token}"
        ),

        "Linkedin-Version": LINKEDIN_VERSION,

        "X-Restli-Protocol-Version": "2.0.0",

        "Content-Type": "application/json",
    }

    payload = {

        "author": author,

        "commentary": text,

        "visibility": "PUBLIC",

        "distribution": {

            "feedDistribution": "MAIN_FEED",

            "targetEntities": [],

            "thirdPartyDistributionChannels": [],
        },

        "lifecycleState": "PUBLISHED",

        "isReshareDisabledByAuthor": False,
    }

    response = requests.post(

        LINKEDIN_POST_URL,

        headers=headers,

        json=payload,

        timeout=60,

    )

    check_response(
        response,
        "LinkedIn post publishing"
    )

    return {

        "status_code": response.status_code,

        "post_id": response.headers.get(
            "x-restli-id"
        ),

        "body": response.text,
    }


# ============================================================
# 14. PUBLISH ALL LINKEDIN POSTS SEQUENTIALLY
# ============================================================

def publish_to_linkedin(draft):

    if not draft.strip():

        raise RuntimeError(
            "Your LinkedIn post cannot be empty."
        )

    # Format again before publishing.
    formatted_draft = format_for_linkedin(
        draft
    )

    chunks = split_into_linkedin_chunks(
        formatted_draft
    )

    if not chunks:

        raise RuntimeError(
            "No publishable content was found."
        )

    results = []

    total = len(chunks)

    # Reset previous publishing results.
    st.session_state.publish_results = []

    # Publish sequentially.
    for index, chunk in enumerate(
        chunks,
        start=1
    ):

        result = publish_single_post(chunk)

        results.append(result)

        # Save each successful result immediately.
        # This preserves partial publishing information
        # if a later post fails.
        st.session_state.publish_results = (
            results.copy()
        )

        logger.info(
            "Published post %s of %s",
            index,
            total
        )

    return results


# ============================================================
# 15. APPLICATION STYLING
# ============================================================

st.markdown(
    """
    <style>

    .block-container {
        max-width: 850px;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    .main-title {
        font-size: 2.2rem;
        font-weight: 750;
        text-align: center;
        margin-bottom: 0.3rem;
    }

    .subtitle {
        text-align: center;
        color: #888888;
        margin-bottom: 2rem;
    }

    .connected-box {
        background: rgba(40, 167, 69, 0.08);
        border: 1px solid rgba(40, 167, 69, 0.35);
        border-radius: 10px;
        padding: 14px;
        margin-bottom: 20px;
    }

    .stButton button {
        border-radius: 8px;
        font-weight: 600;
        min-height: 45px;
    }

    .stTextArea textarea {
        font-size: 15px;
        line-height: 1.65;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# 16. APPLICATION HEADER
# ============================================================

st.markdown(
    '<div class="main-title">'
    '✍️ LinkedIn Post Agent'
    '</div>',
    unsafe_allow_html=True,
)

st.markdown(
    '<div class="subtitle">'
    'Generate. Refine. Publish. Grow your professional presence.'
    '</div>',
    unsafe_allow_html=True,
)


# ============================================================
# 17. VALIDATE CONFIGURATION
# ============================================================

if not validate_configuration():

    st.stop()


# ============================================================
# 18. PROCESS LINKEDIN OAUTH CALLBACK
# ============================================================

handle_oauth_callback()


# ============================================================
# 19. LINKEDIN CONNECTION BAR
# ============================================================

st.markdown("### LinkedIn Account")

if not st.session_state.linkedin_token:

    authorization_url = (
        get_linkedin_authorization_url()
    )

    st.link_button(
        "Connect LinkedIn (Sign in with Google)",

        authorization_url,

        type="primary",

        use_container_width=True,
    )

    st.caption(
        "You'll be redirected to LinkedIn to authorize "
        "access. If available, choose 'Sign in with Google' "
        "on LinkedIn's login screen."
    )

else:

    col1, col2 = st.columns(
        [4, 1]
    )

    with col1:

        st.markdown(

            f"""
            <div class="connected-box">
                <strong>🟢 Connected to LinkedIn</strong><br>
                Connected to LinkedIn as
                <strong>{st.session_state.linkedin_name}</strong>
            </div>
            """,

            unsafe_allow_html=True,

        )

    with col2:

        if st.button(
            "Disconnect",
            use_container_width=True
        ):

            disconnect_linkedin()


st.divider()


# ============================================================
# 20. TOPIC INPUT
# ============================================================

st.markdown(
    "### Create your LinkedIn Post"
)

topic = st.text_input(

    "Enter your topic",

    placeholder=(
        "e.g. How AI is transforming software development"
    ),

)


# ============================================================
# 21. GENERATE LINKEDIN POST
# ============================================================

if st.button(

    "✨ Generate LinkedIn Post",

    type="primary",

    use_container_width=True,

):

    if not topic.strip():

        st.warning(
            "Please enter a topic first."
        )

    else:

        try:

            with st.spinner(
                "Your LinkedIn post is being generated..."
            ):

                generated_post = (
                    generate_linkedin_post(topic)
                )

                st.session_state.post_draft = (
                    generated_post
                )

                st.session_state.draft_topic = (
                    topic
                )

                # Initialize the editor with new content.
                st.session_state.draft_editor = (
                    generated_post
                )

                st.session_state.publish_results = []

                st.session_state.publish_error = None

            st.success(
                "Your LinkedIn post is ready!"
            )

        except Exception as error:

            logger.exception(
                "Groq generation failed."
            )

            st.error(
                "Post generation failed:\n\n"
                f"{str(error)}"
            )


# ============================================================
# 22. POST EDITOR
# ============================================================

if st.session_state.post_draft:

    st.divider()

    st.markdown(
        "### Review and Edit Your Post"
    )

    if "draft_editor" not in st.session_state:

        st.session_state.draft_editor = (
            st.session_state.post_draft
        )

    edited_post = st.text_area(

        "Your LinkedIn Post",

        key="draft_editor",

        height=450,

        help=(
            "Edit the generated content before publishing."
        ),

    )

    # --------------------------------------------------------
    # Live character counter.
    # --------------------------------------------------------

    char_count = len(edited_post)

    if char_count <= MAX_POST_LENGTH:

        st.caption(
            f"Characters: {char_count:,} / "
            f"{MAX_POST_LENGTH:,} · Single LinkedIn post"
        )

    else:

        estimated_chunks = len(
            split_into_linkedin_chunks(
                edited_post
            )
        )

        st.caption(
            f"Characters: {char_count:,} · "
            f"Will be divided into {estimated_chunks} "
            "LinkedIn posts."
        )

    st.progress(
        min(
            char_count / MAX_POST_LENGTH,
            1.0
        )
    )

    # --------------------------------------------------------
    # Publishing button.
    # --------------------------------------------------------

    if st.button(

        "Publish to LinkedIn 🚀",

        type="primary",

        use_container_width=True,

        disabled=(
            not bool(st.session_state.linkedin_token)
            or not bool(edited_post.strip())
        ),

    ):

        try:

            with st.spinner(
                "Publishing your LinkedIn post..."
            ):

                results = publish_to_linkedin(
                    edited_post
                )

            st.session_state.publish_error = None

            st.success(
                f"Successfully published "
                f"{len(results)} LinkedIn post(s)!"
            )

        except Exception as error:

            logger.exception(
                "LinkedIn publishing failed."
            )

            st.session_state.publish_error = (
                str(error)
            )

            st.error(
                "Publishing failed:\n\n"
                f"{str(error)}"
            )

    # --------------------------------------------------------
    # Show partial publishing errors.
    # --------------------------------------------------------

    if st.session_state.publish_error:

        successful = len(
            st.session_state.publish_results
        )

        if successful:

            st.warning(
                f"{successful} post(s) were successfully "
                "published before the error occurred. "
                "Do not blindly republish the entire draft."
            )

    # --------------------------------------------------------
    # Display successful publishing results.
    # --------------------------------------------------------

    if st.session_state.publish_results:

        st.markdown(
            "### Publishing Results"
        )

        for index, result in enumerate(

            st.session_state.publish_results,

            start=1

        ):

            st.success(
                f"Post {index}: HTTP "
                f"{result['status_code']}"
            )

            if result["post_id"]:

                st.code(
                    result["post_id"]
                )

            if result["body"]:

                with st.expander(
                    f"Response details — Post {index}"
                ):

                    st.code(
                        result["body"],
                        language="json"
                    )


# ============================================================
# 23. FOOTER
# ============================================================

st.divider()

st.caption(
    "LinkedIn Post Agent · Powered by Groq AI "
    "and LinkedIn REST API."
)

st.caption(
    "Your LinkedIn access token is maintained in "
    "Streamlit session state and is not displayed."
)
