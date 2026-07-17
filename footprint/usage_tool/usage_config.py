# Configuration for AWS AI Usage Tracker

OUTPUT_CSV = "ai_usage.csv"

# Supported AI services and their CloudWatch log group patterns
SUPPORTED_SERVICES = {
    "bedrock": {
        "log_group": "/aws/bedrock",
        "api_patterns": ["InvokeModel", "InvokeModelWithResponseStream"],
        "token_fields": ["inputTokenCount", "outputTokenCount"],
    },
    "sagemaker": {
        "log_group": "/aws/sagemaker",
        "api_patterns": ["CreateTrainingJob", "CreateTransformJob", "InvokeEndpoint"],
        "token_fields": [],
    },
    "comprehend": {
        "log_group": "/aws/comprehend",
        "api_patterns": ["DetectSentiment", "DetectEntities", "DetectKeyPhrases"],
        "token_fields": [],
    },
    "comprehend-medical": {
        "log_group": "/aws/comprehendmedical",
        "api_patterns": ["DetectEntitiesV2", "DetectPHI", "InferICD10CM", "InferRxNorm", "InferSNOMEDCT"],
        "token_fields": [],
    },
    "translate": {
        "log_group": "/aws/translate",
        "api_patterns": ["TranslateText"],
        "token_fields": ["SourceLanguageCode", "TargetLanguageCode"],
    },
    "transcribe": {
        "log_group": "/aws/transcribe",
        "api_patterns": ["StartTranscriptionJob"],
        "token_fields": [],
    },
    "polly": {
        "log_group": "/aws/polly",
        "api_patterns": ["SynthesizeSpeech"],
        "token_fields": [],
    },
    "kendra": {
        "log_group": "/aws/kendra",
        "api_patterns": ["Query", "Retrieve"],
        "token_fields": [],
    },
    "qbusiness": {
        "log_group": "/aws/qbusiness",
        "api_patterns": ["ChatSync"],
        "token_fields": [],
    },
    "rekognition": {
        "log_group": "/aws/rekognition",
        "api_patterns": ["DetectLabels", "DetectFaces", "RecognizeCelebrities"],
        "token_fields": [],
    },
    "textract": {
        "log_group": "/aws/textract",
        "api_patterns": ["DetectDocumentText", "AnalyzeDocument"],
        "token_fields": [],
    },
    "lex": {
        "log_group": "/aws/lex",
        "api_patterns": ["RecognizeText", "RecognizeUtterance"],
        "token_fields": [],
    },
    "personalize": {
        "log_group": "/aws/personalize",
        "api_patterns": ["GetRecommendations", "GetPersonalizedRanking"],
        "token_fields": [],
    },
    "q": {
        "log_group": "/aws/q",
        "api_patterns": ["SendMessage", "CreateConversation"],
        "token_fields": [],
    },
    "qdeveloper": {
        "log_group": "/aws/codewhisperer",
        "api_patterns": ["GenerateRecommendations", "CreateCodeScan"],
        "token_fields": [],
    },
    "novaact": {
        "log_group": "/aws/nova-act",
        "api_patterns": ["ExecuteWorkflow", "RunAgent"],
        "token_fields": [],
    },
    "bedrock-agents": {
        "log_group": "/aws/bedrock/agents",
        "api_patterns": ["InvokeAgent", "CreateAgent"],
        "token_fields": [],
    },
    "bedrock-kb": {
        "log_group": "/aws/bedrock/knowledge-bases",
        "api_patterns": ["Retrieve", "RetrieveAndGenerate"],
        "token_fields": [],
    },
    "bedrock-guardrails": {
        "log_group": "/aws/bedrock/guardrails",
        "api_patterns": ["ApplyGuardrail"],
        "token_fields": [],
    },
    "bedrock-flows": {
        "log_group": "/aws/bedrock/flows",
        "api_patterns": ["InvokeFlow"],
        "token_fields": [],
    },
    "forecast": {
        "log_group": "/aws/forecast",
        "api_patterns": ["CreateForecast", "QueryForecast"],
        "token_fields": [],
    },
    "fraud-detector": {
        "log_group": "/aws/frauddetector",
        "api_patterns": ["GetEventPrediction", "CreateDetector"],
        "token_fields": [],
    },
    "lookout-vision": {
        "log_group": "/aws/lookoutvision",
        "api_patterns": ["DetectAnomalies", "CreateModel"],
        "token_fields": [],
    },
    "lookout-metrics": {
        "log_group": "/aws/lookoutmetrics",
        "api_patterns": ["GetAnomalyGroup", "ListAnomalyGroupSummaries"],
        "token_fields": [],
    },
    "lookout-equipment": {
        "log_group": "/aws/lookoutequipment",
        "api_patterns": ["ListInferenceEvents", "StartInferenceScheduler"],
        "token_fields": [],
    },
    "codeguru-reviewer": {
        "log_group": "/aws/codeguru/reviewer",
        "api_patterns": ["CreateCodeReview", "ListRecommendations"],
        "token_fields": [],
    },
    "codeguru-profiler": {
        "log_group": "/aws/codeguru/profiler",
        "api_patterns": ["PostAgentProfile", "GetRecommendations"],
        "token_fields": [],
    },
    "devops-guru": {
        "log_group": "/aws/devops-guru",
        "api_patterns": ["ListInsights", "DescribeAnomaly"],
        "token_fields": [],
    },
    "augmented-ai": {
        "log_group": "/aws/augmented-ai",
        "api_patterns": ["StartHumanLoop", "DescribeHumanLoop"],
        "token_fields": [],
    },
    "healthlake": {
        "log_group": "/aws/healthlake",
        "api_patterns": ["StartFHIRImportJob", "StartFHIRExportJob"],
        "token_fields": [],
    },
    "monitron": {
        "log_group": "/aws/monitron",
        "api_patterns": ["CreateProject", "CreateSite"],
        "token_fields": [],
    },
}

# Pricing (USD per 1000 tokens or per unit) — update with current rates
PRICING = {
    "bedrock": {
        "amazon.nova-micro": {"input": 0.03, "output": 0.06},  # per 1M tokens
        "amazon.nova-lite": {"input": 0.06, "output": 0.18},
        "amazon.nova-pro": {"input": 0.80, "output": 2.40},
        "anthropic.claude-3-5-sonnet": {"input": 3.00, "output": 15.00},
        "anthropic.claude-opus-4": {"input": 15.00, "output": 75.00},
        "meta.llama3-70b": {"input": 2.65, "output": 3.50},
    },
    "sagemaker": {
        "per_hour": 0.25,  # varies by instance type
    },
}

FIELDNAMES = [
    "timestamp",
    "principal",
    "principal_name",
    "service",
    "model_or_action",
    "request_tokens",
    "response_tokens",
    "total_tokens",
    "cost_usd",
    "region",
    "source_log",
]

# CloudTrail event names to track
CLOUDTRAIL_EVENTS = {
    "bedrock": ["InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream", "CreateModelCustomizationJob"],
    "sagemaker": [
        "CreateTrainingJob", "CreateTransformJob",
        "InvokeEndpoint", "InvokeEndpointWithResponseStream",
        "CreateEndpoint", "CreateModel",
        "StartNotebookInstance", "StopNotebookInstance", "DescribeNotebookInstance",
        "CreateApp", "DeleteApp",
        "DescribeDomain", "ListDomains", "ListUserProfiles",
    ],
    "comprehend": ["DetectSentiment", "DetectEntities", "DetectKeyPhrases", "DetectSyntax"],
    "comprehend-medical": [
        "DetectEntitiesV2", "DetectPHI",
        "InferICD10CM", "InferRxNorm", "InferSNOMEDCT",
        "StartEntitiesDetectionV2Job", "StartPHIDetectionJob",
        "StartICD10CMInferenceJob", "StartRxNormInferenceJob", "StartSNOMEDCTInferenceJob",
        "ListEntitiesDetectionV2Jobs", "ListPHIDetectionJobs",
    ],
    "translate": ["TranslateText"],
    "transcribe": ["StartTranscriptionJob"],
    "polly": ["SynthesizeSpeech", "SynthesizeSpeechGet", "StartSpeechSynthesisTask", "DescribeVoices", "ListSpeechSynthesisTasks", "ListLexicons"],
    "kendra": ["Query", "Retrieve", "SubmitFeedback"],
    "qbusiness": ["ChatSync", "Chat", "ListConversations"],
    "rekognition": ["DetectLabels", "DetectFaces", "RecognizeCelebrities", "DetectText", "DetectModerationLabels", "AnalyzeId"],
    "textract": ["DetectDocumentText", "AnalyzeDocument", "StartDocumentAnalysis", "AnalyzeExpense", "AnalyzeID"],
    "lex": [
        # Management events (logged by default in CloudTrail)
        "CreateBot", "UpdateBot", "DeleteBot", "DescribeBot",
        "CreateBotAlias", "UpdateBotAlias", "DeleteBotAlias", "DescribeBotAlias",
        "CreateIntent", "UpdateIntent", "DeleteIntent",
        "ListBots", "ListBotAliases", "ListBotVersions",
        # Runtime events below are DATA PLANE events — only appear if Lex data
        # event logging is explicitly enabled in CloudTrail (disabled by default)
        "RecognizeText", "RecognizeUtterance", "PutSession",
    ],
    "personalize": ["GetRecommendations", "GetPersonalizedRanking"],
    "q": ["SendMessage", "StartConversation"],  # GetConversation is UI polling noise, excluded
    "qdeveloper": ["GenerateRecommendations", "GenerateCompletions", "CreateCodeScan", "ListCodeScanFindings"],
    "novaact": ["CreateWorkflowRun", "UpdateWorkflowRun", "CreateWorkflowDefinition", "GetWorkflowDefinition", "ListWorkflowDefinitions", "ListWorkflowRuns"],
    # Bedrock sub-services — all log under bedrock.amazonaws.com with distinct event names
    "bedrock-agents": [
        "InvokeAgent",
        "CreateAgent", "UpdateAgent", "DeleteAgent", "GetAgent", "ListAgents",
        "CreateAgentAlias", "UpdateAgentAlias", "DeleteAgentAlias", "ListAgentAliases",
        "AssociateAgentKnowledgeBase", "DisassociateAgentKnowledgeBase",
        "PrepareAgent",
    ],
    "bedrock-kb": [
        "Retrieve", "RetrieveAndGenerate",
        "CreateKnowledgeBase", "UpdateKnowledgeBase", "DeleteKnowledgeBase", "GetKnowledgeBase", "ListKnowledgeBases",
        "CreateDataSource", "UpdateDataSource", "DeleteDataSource", "GetDataSource", "ListDataSources",
        "StartIngestionJob", "GetIngestionJob", "ListIngestionJobs",
    ],
    "bedrock-guardrails": [
        "ApplyGuardrail",
        "CreateGuardrail", "UpdateGuardrail", "DeleteGuardrail", "GetGuardrail", "ListGuardrails",
        "CreateGuardrailVersion",
    ],
    "bedrock-flows": [
        "InvokeFlow",
        "CreateFlow", "UpdateFlow", "DeleteFlow", "GetFlow", "ListFlows",
        "CreateFlowAlias", "UpdateFlowAlias", "DeleteFlowAlias", "ListFlowAliases",
        "CreateFlowVersion", "GetFlowVersion", "ListFlowVersions",
        "PrepareFlow",
    ],
    "forecast": [
        "QueryForecast", "GetForecast",
        "CreateForecast", "DeleteForecast", "DescribeForecast", "ListForecasts",
        "CreatePredictor", "UpdatePredictor", "DeletePredictor", "DescribePredictor",
        "CreateDataset", "UpdateDataset", "DeleteDataset", "DescribeDataset",
        "CreateDatasetGroup", "UpdateDatasetGroup", "DeleteDatasetGroup", "DescribeDatasetGroup",
    ],
    "fraud-detector": [
        "GetEventPrediction",
        "CreateDetector", "UpdateDetector", "DeleteDetector", "DescribeDetector", "ListDetectors",
        "CreateDetectorVersion", "GetDetectorVersion",
        "GetRules",
    ],
    "lookout-vision": [
        "DetectAnomalies",
        "CreateModel", "UpdateModel", "DeleteModel", "DescribeModel", "ListModels",
        "CreateDataset", "DeleteDataset", "DescribeDataset", "ListDatasetEntries",
        "CreateProject", "DeleteProject", "DescribeProject", "ListProjects",
    ],
    "lookout-metrics": [
        "GetAnomalyGroup", "ListAnomalyGroupSummaries",
        "CreateAnomalyDetector", "UpdateAnomalyDetector", "DeleteAnomalyDetector", "DescribeAnomalyDetector", "ListAnomalyDetectors",
        "ListAnomalousLogGroups",
    ],
    "lookout-equipment": [
        "ListInferenceEvents",
        "StartInferenceScheduler", "StopInferenceScheduler",
        "CreateInferenceScheduler", "UpdateInferenceScheduler", "DeleteInferenceScheduler", "DescribeInferenceScheduler", "ListInferenceSchedulers",
        "DescribeDataIngestionJob", "ListDataIngestionJobs",
    ],
    "codeguru-reviewer": [
        "CreateCodeReview", "DescribeCodeReview", "ListCodeReviews",
        "ListRecommendations",
        "CreateRepositoryAssociation", "AssociateRepository", "DisassociateRepository", "DescribeRepositoryAssociation", "ListRepositoryAssociations",
    ],
    "codeguru-profiler": [
        "PostAgentProfile", "GetProfile",
        "GetRecommendations",
        "CreateProfilingGroup", "UpdateProfilingGroup", "DeleteProfilingGroup", "DescribeProfilingGroup", "ListProfilingGroups",
    ],
    "devops-guru": [
        "ListInsights", "DescribeInsight",
        "DescribeAnomaly", "ListAnomalies",
        "GetResourceCollection", "UpdateResourceCollection",
        "ListAnomalousLogGroups",
        "StartCostOptimization",
    ],
    "augmented-ai": [
        "StartHumanLoop", "DescribeHumanLoop", "StopHumanLoop", "ListHumanLoops",
        "CreateFlowDefinition", "DescribeFlowDefinition", "DeleteFlowDefinition", "ListFlowDefinitions",
        "DeleteIntegrationForm",
    ],
    "healthlake": [
        "StartFHIRImportJob", "StartFHIRExportJob",
        "DescribeFHIRImportJob", "DescribeFHIRExportJob",
        "CreateFHIRDatastore", "DeleteFHIRDatastore", "DescribeFHIRDatastore", "ListFHIRDatastores",
        "StartFHIRDatastoreImportJob", "DescribeFHIRDatastoreImportJob",
    ],
    "monitron": [
        "CreateProject", "UpdateProject", "DeleteProject", "DescribeProject", "ListProjects",
        "CreateSite", "UpdateSite", "DeleteSite", "DescribeSite", "ListSites",
        "AssignSiteAdminUser", "AssignProjectAdminUser",
        "CreateMachineGroup", "UpdateMachineGroup", "DeleteMachineGroup", "ListMachineGroups",
        "CreateDataCollectionJob", "ListDataCollectionJobs",
    ],
}

# Silence CloudTrail/CloudWatch errors for services not available in region
SKIP_ERRORS = {
    "ResourceNotFoundException",
    "InvalidParameterException",
    "InvalidParameterValueException",
    "AccessDeniedException",
    "UnauthorizedOperation",
}
