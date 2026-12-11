import os
import re
import secrets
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

LINKEDIN_AUTH_URL = "https://www.linkedin.com/oauth/v2/authorization"
LINKEDIN_TOKEN_URL = "https://www.linkedin.com/oauth/v2/accessToken"
LINKEDIN_USERINFO_URL = "https://api.linkedin.com/v2/userinfo"
LINKEDIN_POST_URL = "https://api.linkedin.com/rest/posts"

LINKEDIN_VERSION = "202606"
MAX_POST_LENGTH = 2950

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ============================================================
# 2. SECRET MANAGEMENT
# ============================================================

def get_secret(name):
    """
    Read configuration from Streamlit secrets.
    Fall back to environment variables.
    Never request secrets from end-users.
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

    # Remove accidental non-ASCII characters.
    return "".join(
        ch for ch in str(value) if ord(ch) < 128
    ).strip()


GROQ_API_KEY = get_secret("GROQ_API_KEY")
LINKEDIN_CLIENT_ID = get_secret("LINKEDIN_CLIENT_ID")
LINKEDIN_CLIENT_SECRET = get_secret("LINKEDIN_CLIENT_SECRET")
LINKEDIN_REDIRECT_URI = get_secret("LINKEDIN_REDIRECT_URI")


def validate_configuration():
    required = {
        "GROQ_API_KEY": GROQ_API_KEY,
        "LINKEDIN_CLIENT_ID": LINKEDIN_CLIENT_ID,
        "LINKEDIN_CLIENT_SECRET": LINKEDIN_CLIENT_SECRET,
        "LINKEDIN_REDIRECT_URI": LINKEDIN_REDIRECT_URI,
    }

    missing = [
        name for name, value in required.items() if not value
    ]

    if missing:
        st.error(
            "Application configuration is incomplete. "
            "Please contact the application administrator."
        )

        logger.error(
            "Missing configuration variables: %s",
            ", ".join(missing)
        )

        return False

    return True


# ============================================================
# 3. SESSION STATE
# ============================================================

DEFAULT_SESSION = {
    "linkedin_token": None,
    "linkedin_name": None,
    "linkedin_sub": None,
    "linkedin_author": None,
    "oauth_state": None,
    "post_draft": "",
    "publish_results": [],
}

for key, value in DEFAULT_SESSION.items():
    if key not in st.session_state:
        st.session_state[key] = value


# ============================================================
# 4. HTTP ERROR HANDLING
# ============================================================

def check_response(response, operation):
    """
    Raise detailed errors containing the HTTP status
    and response body.
    """

    if not response.ok:
        raise RuntimeError(
            f"{operation} failed.\n\n"
            f"HTTP Status: {response.status_code}\n\n"
            f"Response Body:\n{response.text}"
        )

    return response


# ============================================================
# 5. LINKEDIN OAUTH AUTHENTICATION
# ============================================================

def get_linkedin_authorization_url():

    state = secrets.token_urlsafe(32)

    st.session_state.oauth_state = state

    params = {
        "response_type": "code",
        "client_id": LINKEDIN_CLIENT_ID,
        "redirect_uri": LINKEDIN_REDIRECT_URI,
        "scope": "openid profile w_member_social",
        "state": state,
    }

    return LINKEDIN_AUTH_URL + "?" + urlencode(params)


def exchange_authorization_code(code):

    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": LINKEDIN_REDIRECT_URI,
        "client_id": LINKEDIN_CLIENT_ID,
        "client_secret": LINKEDIN_CLIENT_SECRET,
    }

    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
    }

    response = requests.post(
        LINKEDIN_TOKEN_URL,
        data=payload,
        headers=headers,
        timeout=30,
    )

    check_response(response, "LinkedIn token exchange")

    token_data = response.json()

    access_token = token_data.get("access_token")

    if not access_token:
        raise RuntimeError(
            "LinkedIn did not return an access token."
        )

    return access_token


def get_linkedin_user(access_token):

    headers = {
        "Authorization": f"Bearer {access_token}",
    }

    response = requests.get(
        LINKEDIN_USERINFO_URL,
        headers=headers,
        timeout=30,
    )

    check_response(response, "LinkedIn user information request")

    user_data = response.json()

    sub = user_data.get("sub")
    name = user_data.get("name")

    if not sub or not name:
        raise RuntimeError(
            "LinkedIn user information is incomplete. "
            "Expected sub and name fields."
        )

    return sub, name


def handle_oauth_callback():

    code = st.query_params.get("code")
    returned_state = st.query_params.get("state")
    oauth_error = st.query_params.get("error")

    if oauth_error:
        description = st.query_params.get(
            "error_description",
            "LinkedIn authorization was unsuccessful."
        )

        st.query_params.clear()
        st.error(f"LinkedIn authorization error: {description}")

        st.session_state.oauth_state = None
        return

    if not code:
        return

    expected_state = st.session_state.oauth_state

    if (
        not expected_state
        or not returned_state
        or not secrets.compare_digest(
            str(expected_state),
            str(returned_state)
        )
    ):
        st.query_params.clear()
        st.session_state.oauth_state = None

        st.error(
            "OAuth state verification failed. "
            "Please connect your LinkedIn account again."
        )
        return

    try:
        with st.spinner("Connecting your LinkedIn account..."):

            access_token = exchange_authorization_code(code)

            sub, name = get_linkedin_user(access_token)

            # Store the OAuth subject and associated member URN.
            author_urn = f"urn:li:person:{sub}"

            st.session_state.linkedin_token = access_token
            st.session_state.linkedin_sub = sub
            st.session_state.linkedin_name = name
            st.session_state.linkedin_author = author_urn

            st.session_state.oauth_state = None

            st.query_params.clear()

            st.success(
                f"Successfully connected to LinkedIn as {name}!"
            )

            st.rerun()

    except Exception as error:

        logger.exception("LinkedIn OAuth callback failed")

        st.query_params.clear()
        st.session_state.oauth_state = None

        st.error(
            f"LinkedIn connection failed:\n\n{str(error)}"
        )


# ============================================================
# 6. LINKEDIN DISCONNECTION
# ============================================================

def disconnect_linkedin():

    st.session_state.linkedin_token = None
    st.session_state.linkedin_name = None
    st.session_state.linkedin_sub = None
    st.session_state.linkedin_author = None
    st.session_state.oauth_state = None

    st.session_state.post_draft = ""
    st.session_state.publish_results = []

    st.session_state.pop("draft_editor", None)

    st.rerun()


# ============================================================
# 7. UNICODE FORMATTING ENGINE
# ============================================================

def unicode_convert(text, style):
    """
    Convert regular ASCII letters and digits into
    mathematical Unicode alphabets.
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
                chr(mapping["upper"] + ord(char) - ord("A"))
            )

        elif "a" <= char <= "z":
            converted.append(
                chr(mapping["lower"] + ord(char) - ord("a"))
            )

        elif "0" <= char <= "9" and mapping["digit"]:
            converted.append(
                chr(mapping["digit"] + ord(char) - ord("0"))
            )

        else:
            converted.append(char)

    return "".join(converted)


def format_for_linkedin(text):
    """
    Convert Markdown-like formatting into Unicode
    formatting that LinkedIn can display.

    URLs are protected from slash-based highlighting.
    """

    if not text:
        return ""

    # Remove code fences.
    text = re.sub(r"```[a-zA-Z0-9_+-]*\s*", "", text)
    text = text.replace("```", "")

    # Remove horizontal rules.
    text = re.sub(
        r"(?m)^\s*(?:-{3,}|\*{3,}|_{3,})\s*$",
        "",
        text
    )

    # Remove Markdown heading symbols.
    text = re.sub(
        r"(?m)^\s{0,3}#{1,6}\s+",
        "",
        text
    )

    # Convert Markdown bullets into LinkedIn bullets.
    text = re.sub(
        r"(?m)^\s*[-*+]\s+",
        "• ",
        text
    )

    # Bold italic: ***text***
    text = re.sub(
        r"\*\*\*(.+?)\*\*\*",
        lambda m: unicode_convert(
            m.group(1), "bold_italic"
        ),
        text,
        flags=re.DOTALL
    )

    # Bold: **text**
    text = re.sub(
        r"\*\*(.+?)\*\*",
        lambda m: unicode_convert(
            m.group(1), "bold"
        ),
        text,
        flags=re.DOTALL
    )

    text = re.sub(
        r"__(.+?)__",
        lambda m: unicode_convert(
            m.group(1), "bold"
        ),
        text,
        flags=re.DOTALL
    )

    # Highlight: //text//
    # Negative lookbehind prevents matching https://
    text = re.sub(
        r"(?<!:)//(.+?)//",
        lambda m: unicode_convert(
            m.group(1), "bold"
        ),
        text,
        flags=re.DOTALL
    )

    # Italic: *text*
    text = re.sub(
        r"(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)",
        lambda m: unicode_convert(
            m.group(1), "italic"
        ),
        text,
        flags=re.DOTALL
    )

    # Italic: _text_
    text = re.sub(
        r"(?<!_)_(?!_)(.+?)(?<!_)_(?!_)",
        lambda m: unicode_convert(
            m.group(1), "italic"
        ),
        text,
        flags=re.DOTALL
    )

    # Clean excessive blank lines.
    text = re.sub(r"\n[ \t]*\n(?:[ \t]*\n)+", "\n\n", text)

    return text.strip()


# ============================================================
# 8. GROQ AI POST GENERATION
# ============================================================

SYSTEM_PROMPT = """
You are an expert LinkedIn content strategist,
LinkedIn SEO specialist, and inbound lead-generation copywriter.

Your job is to create high-quality LinkedIn posts that
attract the right audience, build credibility, encourage
meaningful engagement, and generate potential business leads.

CONTENT REQUIREMENTS:

1. Start with a powerful, keyword-rich two-line hook.
2. Make the opening interesting enough to encourage readers
   to click "See more".
3. Identify the central problem, opportunity, or insight.
4. Provide practical, valuable, actionable information.
5. Use short paragraphs and readable spacing.
6. Use numbered lists or bullet points when appropriate.
7. Include relevant industry keywords naturally.
8. Avoid unnecessary jargon and generic motivational language.
9. Maintain a professional but conversational human tone.
10. End with a low-friction call to action encouraging readers
    to comment, share an experience, or send a DM.
11. Include 3-5 relevant hashtags at the end.
12. Do not invent statistics, research, or factual claims.
13. Avoid exaggerated promises and artificial engagement bait.
14. Do not include explanations about how you generated the post.

FORMATTING:

Use Markdown-like formatting because the application
will convert it into LinkedIn-compatible Unicode.

Use:
**bold text**
*italic text*
- bullet points
# Headings

Keep the post focused, valuable, and natural.

Return ONLY the finished LinkedIn post.
"""


def generate_linkedin_post(topic):

    if not GROQ_API_KEY:
        raise RuntimeError("Groq API configuration is missing.")

    client = Groq(api_key=GROQ_API_KEY)

    completion = client.chat.completions.create(
        model="openai/gpt-oss-120b",

        messages=[
            {
                "role": "system",
                "content": SYSTEM_PROMPT,
            },
            {
                "role": "user",
                "content": (
                    f"Create a professional LinkedIn post "
                    f"about the following topic:\n\n{topic}"
                ),
            },
        ],

        temperature=0.7,
        max_completion_tokens=2500,
    )

    generated_text = completion.choices[0].message.content

    if not generated_text:
        raise RuntimeError(
            "Groq returned an empty response."
        )

    # Format immediately after generation.
    return format_for_linkedin(generated_text)


# ============================================================
# 9. LONG POST SPLITTING ENGINE
# ============================================================

def split_into_linkedin_chunks(text, max_chars=MAX_POST_LENGTH):
    """
    Split long posts into independent LinkedIn posts.

    Prefer paragraph and sentence boundaries.
    Fall back to word boundaries when necessary.

    A 50-character safety margin is reserved for
    the (i/N) labels.
    """

    text = text.strip()

    if not text:
        return []

    if len(text) <= max_chars:
        return [text]

    content_limit = max_chars - 50

    paragraphs = re.split(r"\n\s*\n", text)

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

                        # Handle exceptionally long individual words.
                        while len(word) > content_limit:
                            pieces.append(word[:content_limit])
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

    # Greedily combine segments into chunks.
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

    # Add sequential numbering.
    numbered_chunks = []

    for index, chunk in enumerate(chunks, start=1):

        label = f"({index}/{total})\n\n"

        numbered = label + chunk

        if len(numbered) > max_chars:
            raise RuntimeError(
                "A generated LinkedIn chunk exceeds "
                "the configured character limit."
            )

        numbered_chunks.append(numbered)

    return numbered_chunks


# ============================================================
# 10. LINKEDIN PUBLISHING ENGINE
# ============================================================

def publish_single_post(text):

    access_token = st.session_state.linkedin_token
    author = st.session_state.linkedin_author

    if not access_token or not author:
        raise RuntimeError(
            "Please connect your LinkedIn account first."
        )

    headers = {
        "Authorization": f"Bearer {access_token}",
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

    check_response(response, "LinkedIn post publishing")

    return {
        "status_code": response.status_code,
        "post_id": response.headers.get("x-restli-id"),
        "body": response.text,
    }


def publish_to_linkedin(draft):

    if not draft.strip():
        raise RuntimeError(
            "The LinkedIn post cannot be empty."
        )

    # Format again immediately before publishing.
    formatted_draft = format_for_linkedin(draft)

    chunks = split_into_linkedin_chunks(
        formatted_draft
    )

    if not chunks:
        raise RuntimeError("No publishable content found.")

    results = []

    # Publish sequentially.
    for index, chunk in enumerate(chunks, start=1):

        result = publish_single_post(chunk)

        results.append(result)

        logger.info(
            "Published LinkedIn post %s of %s",
            index,
            len(chunks)
        )

    return results


# ============================================================
# 11. APPLICATION STYLING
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
# 12. APPLICATION HEADER
# ============================================================

st.markdown(
    '<div class="main-title">✍️ LinkedIn Post Agent</div>',
    unsafe_allow_html=True,
)

st.markdown(
    '<div class="subtitle">'
    'Generate. Refine. Publish. Grow your professional presence.'
    '</div>',
    unsafe_allow_html=True,
)


# ============================================================
# 13. CHECK CONFIGURATION AND PROCESS OAUTH
# ============================================================

if not validate_configuration():
    st.stop()

handle_oauth_callback()


# ============================================================
# 14. LINKEDIN CONNECTION BAR
# ============================================================

st.markdown("### LinkedIn Account")

if not st.session_state.linkedin_token:

    auth_url = get_linkedin_authorization_url()

    st.link_button(
        "Connect LinkedIn (Sign in with Google)",
        auth_url,
        type="primary",
        use_container_width=True,
    )

    st.caption(
        "You'll be redirected to LinkedIn to authorize access. "
        "You can choose 'Sign in with Google' on LinkedIn's "
        "login screen if that option is available."
    )

else:

    col1, col2 = st.columns([4, 1])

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
# 15. TOPIC INPUT AND GENERATION
# ============================================================

st.markdown("### Create your LinkedIn Post")

topic = st.text_input(
    "Enter your topic",
    placeholder=(
        "e.g. How AI is transforming software development"
    ),
)

if st.button(
    "✨ Generate LinkedIn Post",
    type="primary",
    use_container_width=True,
):

    if not topic.strip():

        st.warning("Please enter a topic first.")

    else:

        try:

            with st.spinner(
                "Your LinkedIn post is being generated..."
            ):

                generated_post = generate_linkedin_post(topic)

                st.session_state.post_draft = generated_post

                # Initialize editable widget with new content.
                st.session_state.draft_editor = generated_post

                st.session_state.publish_results = []

            st.success("Your LinkedIn post is ready!")

        except Exception as error:

            logger.exception("Post generation failed")

            st.error(
                f"Post generation failed:\n\n{str(error)}"
            )


# ============================================================
# 16. EDITOR AND LIVE CHARACTER COUNTER
# ============================================================

if st.session_state.post_draft:

    st.divider()

    st.markdown("### Review and Edit Your Post")

    if "draft_editor" not in st.session_state:
        st.session_state.draft_editor = (
            st.session_state.post_draft
        )

    edited_post = st.text_area(
        "Your LinkedIn Post",
        key="draft_editor",
        height=450,
        help=(
            "You can edit the generated post before publishing."
        ),
    )

    char_count = len(edited_post)

    if char_count <= 2950:

        st.caption(
            f"Characters: {char_count:,} / 2,950 "
            "· Single LinkedIn post"
        )

    elif char_count < 3000:

        st.caption(
            f"Characters: {char_count:,} / 2,950 "
            "· Will be split into multiple posts"
        )

    else:

        st.warning(
            f"Characters: {char_count:,} "
            "· This content will be split into multiple posts."
        )

    st.progress(min(char_count / 3000, 1.0))

    if st.button(
        "Publish to LinkedIn 🚀",
        type="primary",
        use_container_width=True,
        disabled=not bool(
            st.session_state.linkedin_token
        ) or not bool(edited_post.strip()),
    ):

        try:

            with st.spinner(
                "Publishing your post to LinkedIn..."
            ):

                results = publish_to_linkedin(
                    edited_post
                )

                st.session_state.publish_results = results

            st.success(
                f"Successfully published "
                f"{len(results)} LinkedIn post(s)!"
            )

        except Exception as error:

            logger.exception("LinkedIn publishing failed")

            st.error(
                f"Publishing failed:\n\n{str(error)}"
            )

    # Display publishing results.
    if st.session_state.publish_results:

        st.markdown("### Publishing Results")

        for index, result in enumerate(
            st.session_state.publish_results,
            start=1
        ):

            st.success(
                f"Post {index}: HTTP "
                f"{result['status_code']}"
            )

            if result["post_id"]:
                st.code(result["post_id"])

            if result["body"]:
                with st.expander(
                    f"Response details — Post {index}"
                ):
                    st.code(result["body"], language="json")


# ============================================================
# 17. FOOTER
# ============================================================

st.divider()

st.caption(
    "LinkedIn Post Agent · Powered by Groq AI "
    "and the LinkedIn API."
)

st.caption(
    "Your LinkedIn access token is maintained in the "
    "application session and is not displayed in the UI."
)