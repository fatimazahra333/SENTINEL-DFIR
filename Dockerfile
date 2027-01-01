FROM python:3.12-slim

WORKDIR /app

# System dependencies for forensic tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    wget \
    curl \
    libxml2-dev \
    libxslt1-dev \
    zlib1g-dev \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Optional standalone binaries (yara64, capa, floss) are expected under tools/bin/
# On Windows, use scripts/install_tools.ps1 to download them.
# On Linux, place binaries in tools/bin/ and ensure they are executable.

EXPOSE 8000

CMD ["python", "-m", "backend.main"]
