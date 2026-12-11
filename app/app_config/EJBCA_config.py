# coding: latin-1
###############################################################################
# Copyright (c) 2023 European Commission
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
###############################################################################
"""
This EJBCA_config.py contains configuration data for the EJBCA service. 

NOTE: You should only change it if you understand what you're doing.
"""

import logging
from logging.handlers import TimedRotatingFileHandler
import os
from flask import  session

from .config import ConfService as cfgserv

class EJBCA_Config:

    cahost=os.getenv("CA_HOST")
    clientP12ArchiveFilepath=os.getenv("CLIENTP12_ARCHIVE_FILEPATH")
    clientP12ArchivePassword=os.getenv("CLIENTP12_ARCHIVE_PASSWORD")
    managementCA=os.getenv("MANAGEMENT_CA")

    # Endpoint:
    endpoint= "/certificate/pkcs10enroll"
    # Values required by the endpoint "/pkcs10enroll":
    certificateProfileName= os.getenv("CERTIFICATE_PROFILE_NAME")
    endEntityProfileName= os.getenv("END_ENTITY_PROFILE_NAME")
    # Profiles used for the Age Verification ("AV") country code:
    avCertificateProfile= os.getenv("AV_CERTIFICATE_PROFILE", "mDL_Reader_Auth_AgeV_ISO_18013-7")
    avEndEntityProfile= os.getenv("AV_END_ENTITY_PROFILE", "IACA_AgeV-mdocReader_ISO-18013-7")
    # Optional profiles for natural persons (NCP-n), see #50. When unset, natural
    # persons use CERTIFICATE_PROFILE_NAME and END_ENTITY_PROFILE_NAME as before.
    naturalPersonCertificateProfile= os.getenv("NATURAL_PERSON_CERTIFICATE_PROFILE_NAME") or None
    naturalPersonEndEntityProfile= os.getenv("NATURAL_PERSON_END_ENTITY_PROFILE_NAME") or None


    username=os.getenv("EJBCA_USERNAME")
    password=os.getenv("EJBCA_PASSWORD")
    includeChain= True

    countries={
      "CZ":"WRPAC Issuer CA - CZ 01",
      "EE":"WRPAC Issuer CA - EE 01",
      "EU":"WRPAC Issuer CA - EU 01",
      "LU":"WRPAC Issuer CA - LU 01",
      "NL":"WRPAC Issuer CA - NL 01",
      "PT":"WRPAC Issuer CA - PT 01",
      "UT":"WRPAC Issuer CA - UT 01",
      "AV":"Age Verification Issuer CA 01"
    }

