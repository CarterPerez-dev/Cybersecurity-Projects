# ©AngelaMos | 2026
# newcomer.dockerfile
#
# Fresh systems to try the installers on. Each has an ordinary user who may use
# sudo, bash, and curl, but neither git nor a compiler. openSUSE is the only one
# whose image lacks the awk that every installed system has.

ARG SYSTEM=debian

FROM debian:13 AS debian
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl sudo

FROM ubuntu:24.04 AS ubuntu
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl sudo

FROM fedora:45 AS fedora
RUN dnf install -y -q curl sudo

FROM archlinux:latest AS arch
RUN pacman -Syu --noconfirm --needed curl sudo

# Usually the nearest mirror hands out the packages. Some mirrors turn away the
# machines of GitHub, and others lag behind when openSUSE publishes new packages.
# This server has no mirrors, and those that belong to the image do not change.
# zypper ends with 106 if one of its sources was out of reach, such as the one
# for video codecs, although everything that was asked for is installed
FROM opensuse/tumbleweed:latest AS suse
RUN . /etc/os-release \
    && sed -i -e "s#//download\.#//downloadcontentcdn.#" \
        -e "s#\.org/tumbleweed/#.org/history/$VERSION_ID/tumbleweed/#" /etc/zypp/repos.d/*.repo \
    && { zypper --non-interactive install curl gawk shadow sudo || [ $? -eq 106 ]; }

FROM alpine:3.25 AS alpine
RUN apk add --no-cache bash curl shadow sudo

FROM ${SYSTEM}
RUN useradd --create-home --shell /bin/bash newcomer \
    && echo 'newcomer ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/newcomer \
    && install -d -o newcomer -m 700 /run/user/newcomer
COPY newcomer.sh /usr/local/bin/
USER newcomer
ENV USER=newcomer SHELL=/bin/bash XDG_RUNTIME_DIR=/run/user/newcomer
WORKDIR /home/newcomer
