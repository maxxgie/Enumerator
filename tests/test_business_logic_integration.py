"""Integration tests for Business Logic Testing (Category 9)."""

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from scanner.platform.business_logic.engine import (
    BusinessLogicEngine,
    BusinessLogicResult,
    Endpoint,
    IDORFinder,
    IDORResult,
    LogicPatternLibrary,
    MutationResult,
    MutationStrategy,
    Parameter,
    ParamPermuter,
    ParamType,
    PatternMatch,
    RaceConditionResult,
    RaceConditionTester,
)


class TestParamPermuter:
    """Test the parameter mutation engine."""

    def test_permuter_initialization(self):
        """Test ParamPermuter initialization."""
        permuter = ParamPermuter(max_mutations_per_param=20)
        assert permuter.max_mutations_per_param == 20

    def test_generate_mutations_integer(self):
        """Test mutations for integer parameters."""
        permuter = ParamPermuter(max_mutations_per_param=50)

        param = Parameter(
            name="user_id",
            param_type=ParamType.INTEGER,
            required=True,
            min_value=1,
            max_value=1000,
        )

        mutations = permuter.generate_mutations(param, 500)

        assert len(mutations) > 0
        assert len(mutations) <= 50

        # Check that we have MutationResult objects
        for m in mutations:
            assert isinstance(m, MutationResult)
            assert m.parameter == "user_id"
            assert m.strategy in MutationStrategy

    def test_generate_mutations_string(self):
        """Test mutations for string parameters."""
        permuter = ParamPermuter(max_mutations_per_param=50)

        param = Parameter(
            name="username",
            param_type=ParamType.STRING,
            required=True,
            min_value=3,
            max_value=20,
        )

        mutations = permuter.generate_mutations(param, "validuser")

        assert len(mutations) > 0
        for m in mutations:
            assert isinstance(m, MutationResult)

    def test_generate_mutations_enum(self):
        """Test mutations for enum parameters."""
        permuter = ParamPermuter(max_mutations_per_param=50)

        param = Parameter(
            name="role",
            param_type=ParamType.STRING,
            required=True,
            enum_values=["admin", "user", "guest"],
        )

        mutations = permuter.generate_mutations(param, "user")

        assert len(mutations) > 0
        for m in mutations:
            assert isinstance(m, MutationResult)

    def test_apply_boundary_strategy(self):
        """Test boundary value analysis mutations."""
        permuter = ParamPermuter()

        param = Parameter(
            name="age",
            param_type=ParamType.INTEGER,
            min_value=18,
            max_value=100,
        )

        mutations = permuter._apply_strategy(param, 50, MutationStrategy.BOUNDARY)

        # Should include min-1, min, min+1, max-1, max, max+1
        assert 17 in mutations  # min - 1
        assert 18 in mutations  # min
        assert 19 in mutations  # min + 1
        assert 99 in mutations  # max - 1
        assert 100 in mutations  # max
        assert 101 in mutations  # max + 1

    def test_apply_type_confusion_strategy(self):
        """Test type confusion mutations."""
        permuter = ParamPermuter()

        param = Parameter(
            name="count",
            param_type=ParamType.INTEGER,
        )

        mutations = permuter._apply_strategy(param, 10, MutationStrategy.TYPE_CONFUSION)

        # Should include string, boolean representations
        assert "123" in mutations  # string version
        assert "true" in mutations  # boolean
        assert "abc" in mutations
        assert "[]" in mutations
        assert "{}" in mutations

    def test_apply_special_chars_strategy(self):
        """Test special character mutations."""
        permuter = ParamPermuter()

        param = Parameter(
            name="input",
            param_type=ParamType.STRING,
        )

        mutations = permuter._apply_strategy(param, "test", MutationStrategy.SPECIAL_CHARS)

        # Should include various special characters
        mut_str = str(mutations)
        assert any(c in mut_str for c in ["<script>", "OR '1'='1", "jndi:ldap", "../../etc/passwd"])


class TestRaceConditionTester:
    """Test race condition detection."""

    @pytest.mark.asyncio
    async def test_tester_initialization(self):
        """Test RaceConditionTester initialization."""
        tester = RaceConditionTester(max_concurrent=5, timeout=10.0)
        assert tester.max_concurrent == 5
        assert tester.timeout == 10.0

    @pytest.mark.asyncio
    async def test_test_endpoint_no_vulnerability(self):
        """Test race condition test with no vulnerability."""
        tester = RaceConditionTester(max_concurrent=3, timeout=5.0)

        endpoint = Endpoint(
            path="/api/transfer",
            method="POST",
            parameters=[
                Parameter(name="from", param_type=ParamType.INTEGER),
                Parameter(name="to", param_type=ParamType.INTEGER),
                Parameter(name="amount", param_type=ParamType.INTEGER),
            ],
        )

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_response.text = '{"success": true, "balance": 100}'
        mock_response.headers = {}
        mock_client.post.return_value = mock_response

        # The actual API uses num_requests parameter
        result = await tester.test_endpoint(mock_client, endpoint, {"from": 1, "to": 2, "amount": 100}, num_requests=3)

        assert isinstance(result, RaceConditionResult)
        assert result.endpoint == "/api/transfer"
        assert result.method == "POST"
        assert result.concurrent_requests == 3
        assert len(result.responses) == 3
        assert result.vulnerability_found is False

    def test_detect_state_changes(self):
        """Test state change detection from responses."""
        tester = RaceConditionTester()

        responses = [
            {"status": 200, "body": "same"},
            {"status": 200, "body": "different"},
            {"status": 200, "body": "same"},
        ]

        changes = tester._detect_state_changes(responses)

        assert len(changes) > 0
        # Should detect the inconsistent body
        change_types = [c["type"] for c in changes]
        assert "response_body_inconsistency" in change_types


class TestIDORFinder:
    """Test IDOR (Insecure Direct Object Reference) detection."""

    @pytest.mark.asyncio
    async def test_finder_initialization(self):
        """Test IDORFinder initialization."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        finder = IDORFinder(mock_client)
        assert finder.client == mock_client

    @pytest.mark.asyncio
    async def test_test_idor_negative(self):
        """Test IDOR test with no vulnerability."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)

        # The substituted request fails (403/404) - IDOR finder only tests substituted values
        mock_response_sub = AsyncMock()
        mock_response_sub.status_code = 403
        mock_response_sub.text = '{"error": "Forbidden"}'

        mock_client.get.side_effect = [mock_response_sub]

        finder = IDORFinder(mock_client)

        # Use a query parameter instead of path parameter
        endpoint = Endpoint(
            path="/api/users",
            method="GET",
            parameters=[
                Parameter(name="id", param_type=ParamType.INTEGER, location="query"),
            ],
        )

        # The actual API takes a list of test_values
        results = await finder.test_idor(endpoint, "id", "1", ["2"])

        assert isinstance(results, list)
        assert len(results) == 1
        result = results[0]
        assert isinstance(result, IDORResult)
        assert result.endpoint == "/api/users"
        assert result.parameter == "id"
        assert result.original_value == "1"
        assert result.tested_value == "2"
        # Should not be accessible since substitution returns 403
        assert result.accessible is False
        assert result.response_status == 403

    @pytest.mark.asyncio
    async def test_test_idor_positive(self):
        """Test IDOR test with vulnerability found."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)

        # Both requests succeed with different data
        mock_response_orig = AsyncMock()
        mock_response_orig.status_code = 200
        mock_response_orig.text = '{"id": 1, "owner": "user1", "email": "user1@example.com"}'

        mock_response_sub = AsyncMock()
        mock_response_sub.status_code = 200
        mock_response_sub.text = '{"id": 2, "owner": "user2", "email": "user2@example.com"}'

        mock_client.get.side_effect = [mock_response_orig, mock_response_sub]

        finder = IDORFinder(mock_client)

        endpoint = Endpoint(
            path="/api/users/{id}",
            method="GET",
            parameters=[
                Parameter(name="id", param_type=ParamType.INTEGER, location="path"),
            ],
        )

        results = await finder.test_idor(endpoint, "id", "1", ["2"])

        assert len(results) == 1
        result = results[0]
        assert result.accessible is True
        assert result.evidence["test_value"] == "2"

    @pytest.mark.asyncio
    async def test_test_idor_request_error_recorded(self):
        """Transport errors yield an inaccessible result carrying the error."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.get.side_effect = RuntimeError("connection refused")

        finder = IDORFinder(mock_client)
        endpoint = Endpoint(
            path="/api/users",
            method="GET",
            parameters=[
                Parameter(name="id", param_type=ParamType.INTEGER, location="query"),
            ],
        )

        results = await finder.test_idor(endpoint, "id", "1", ["2"])

        assert len(results) == 1
        result = results[0]
        assert result.accessible is False
        assert result.response_status == 0
        assert result.error == "connection refused"


class TestLogicPatternLibrary:
    """Test the business logic pattern library."""

    def test_library_initialization(self):
        """Test LogicPatternLibrary initialization."""
        library = LogicPatternLibrary()
        assert library is not None
        # Should have built-in patterns
        assert len(library.patterns) > 0

    def test_pattern_matching(self):
        """Test pattern matching against endpoints."""
        library = LogicPatternLibrary()

        # Create an endpoint that matches a pattern (e.g., price manipulation)
        endpoint = Endpoint(
            path="/api/orders",
            method="POST",
            parameters=[
                Parameter(name="price", param_type=ParamType.FLOAT, required=True),
                Parameter(name="quantity", param_type=ParamType.INTEGER, required=True),
            ],
        )

        param = Parameter(name="price", param_type=ParamType.FLOAT)

        # Mock response
        mock_response = MagicMock(spec=httpx.Response)
        mock_response.status_code = 200
        mock_response.json.return_value = {"order_id": 123, "total": 100.0}

        matches = library.match(endpoint, param, mock_response)

        # Should find patterns like price manipulation, negative price, etc.
        assert isinstance(matches, list)
        for match in matches:
            assert isinstance(match, PatternMatch)
            assert match.pattern_name != ""
            assert match.severity in ["critical", "high", "medium", "low", "info"]


class TestBusinessLogicEngine:
    """Test the main BusinessLogicEngine integration."""

    @pytest.mark.asyncio
    async def test_engine_initialization(self):
        """Test BusinessLogicEngine initialization."""
        engine = BusinessLogicEngine(base_url="https://api.example.com")
        await engine.stop()

    @pytest.mark.asyncio
    async def test_scan_endpoints(self):
        """Test scanning endpoints for business logic flaws."""
        engine = BusinessLogicEngine(base_url="https://api.example.com")

        endpoints = [
            Endpoint(
                path="/api/users/{id}",
                method="GET",
                parameters=[
                    Parameter(name="id", param_type=ParamType.INTEGER, location="path"),
                ],
            ),
            Endpoint(
                path="/api/orders",
                method="POST",
                parameters=[
                    Parameter(name="price", param_type=ParamType.FLOAT),
                    Parameter(name="quantity", param_type=ParamType.INTEGER),
                ],
            ),
        ]

        await engine.start()

        # Mock the HTTP client
        with patch.object(engine, "client", new_callable=AsyncMock) as mock_client:
            mock_response = AsyncMock()
            mock_response.status_code = 200
            mock_response.text = '{"success": true}'
            mock_response.headers = {}
            mock_client.get.return_value = mock_response
            mock_client.post.return_value = mock_response

            result = await engine.scan_endpoints(endpoints)

        assert isinstance(result, BusinessLogicResult)
        assert result.endpoints_tested == 2
        assert result.target_url == "https://api.example.com"
        assert isinstance(result.mutations, list)
        assert isinstance(result.race_conditions, list)
        assert isinstance(result.idor_findings, list)
        assert isinstance(result.pattern_matches, list)

        await engine.stop()

    def test_generate_summary(self):
        """Test summary generation."""
        engine = BusinessLogicEngine(base_url="https://api.example.com")

        result = BusinessLogicResult(
            scan_id="test-scan",
            target_url="https://api.example.com",
            endpoints_tested=2,
            mutations=[],
            race_conditions=[],
            idor_findings=[],
            pattern_matches=[],
        )

        summary = engine._generate_summary(result)

        # The actual implementation returns these keys
        assert "total_mutations" in summary
        assert summary["total_mutations"] == 0
        assert "successful_mutations" in summary
        assert "error_mutations" in summary
        assert "race_conditions_tested" in summary
        assert "race_vulnerabilities" in summary
        assert "idor_findings" in summary
        assert "pattern_matches" in summary
        assert "critical_patterns" in summary
        assert "high_patterns" in summary


if __name__ == "__main__":
    pytest.main([__file__, "-v"])