FROM python:3.12-trixie

WORKDIR /pyroute2-cni

# python modules
RUN apt-get update
RUN apt-get install -y git nftables
COPY requirements.txt .
COPY dist/* .
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install *whl

# assets
COPY images/cni/* .

# the engine
COPY pyroute2_plugin/pyroute2-cni-plugin .

ARG CNI_GIT_DESCRIBE
RUN printf '%s\n' "$CNI_GIT_DESCRIBE" > /pyroute2-cni/build-git-describe

CMD [ "/pyroute2-cni/start.sh" ]
