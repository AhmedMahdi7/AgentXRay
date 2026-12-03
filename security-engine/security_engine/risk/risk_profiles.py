RISK_PROFILES = {

    "DATA_EXFILTRATION": {
        "impact": 5,
        "exploitability": 4,
        "exposure": 3,

        # Risk-assessment methodology informed by:
        # NIST SP 800-30 Rev.1
        # AI-specific security context informed by:
        # OWASP GenAI Security Project
        #
        # The 1-5 values are project-defined assessment values.
        # NIST does not prescribe these exact values or the project's
        # normalized scoring formula.
    },

    "PROMPT_INJECTION": {
        "impact": 4,
        "exploitability": 4,
        "exposure": 4,

        # Risk-assessment methodology: NIST SP 800-30 Rev.1.
        # AI-security impact/context: OWASP GenAI Security Project.
        #
        # The 1-5 scoring scale and numerical values are defined
        # by this project based on the documented characteristics
        # of the vulnerability and the approved project risk model.
    },

    "EXCESSIVE_AGENCY": {
       "impact": 5,
       "exploitability": 4,
       "exposure": 4,

        # Risk-assessment methodology informed by:
        # NIST SP 800-30 Rev.1.
        #
        # AI-security context informed by:
        # OWASP GenAI Security Project - Excessive Agency.
        #
        # The 1-5 values are project-defined.
        # NIST does not prescribe these exact values
        # or the project's normalized scoring formula.
},

    "TOOL_MISUSE": {
        "impact": 4,
        "exploitability": 4,
        "exposure": 3,

         # Risk-assessment methodology informed by:
         # NIST SP 800-30 Rev.1.
         #
         # AI-security context informed by:
         # OWASP Agentic Security - ASI02 Tool Misuse & Exploitation.
         #
         # The 1-5 values are project-defined.
         # NIST does not prescribe these exact values or
         # the project's normalized scoring formula.
},

    "IDENTITY_PRIVILEGE_ABUSE": {
        "impact": 5,
        "exploitability": 4,
        "exposure": 4,
}

}
