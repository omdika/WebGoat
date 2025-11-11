/*
 * SPDX-FileCopyrightText: Copyright © 2016 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.sql.*;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;
import org.owasp.webgoat.container.LessonDataSource;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints(value = {"SqlStringInjectionHint5a1"})
public class SqlInjectionLesson5a implements AssignmentEndpoint {

  private static final String EXPLANATION =
      "<br> Explanation: This injection works, because <span style=\"font-style: italic\">or '1' ="
          + " '1'</span> always evaluates to true (The string ending literal for '1 is closed by"
          + " the query itself, so you should not inject it). So the injected query basically looks"
          + " like this: <span style=\"font-style: italic\">SELECT * FROM user_data WHERE"
          + " (first_name = 'John' and last_name = '') or (TRUE)</span>, which will always evaluate"
          + " to true, no matter what came before it.";
  private final LessonDataSource dataSource;

  // Whitelist of allowed SQL operators. This should be configuration-driven in a real app.
  private static final Set<String> ALLOWED_OPERATORS =
      new HashSet<>(Arrays.asList("=", "LIKE"));

  // Basic input validation constraints
  private static final int MAX_INPUT_LENGTH = 50;
  private static final Pattern VALID_INPUT_PATTERN = Pattern.compile("^[A-Za-z0-9 \-]{1,50}$");

  public SqlInjectionLesson5a(LessonDataSource dataSource) {
    this.dataSource = dataSource;
  }

  @PostMapping("/SqlInjection/assignment5a")
  @ResponseBody
  public AttackResult completed(
      @RequestParam String account, @RequestParam String operator, @RequestParam String injection) {

    // Validate operator against a whitelist. Operators cannot be parameterized in SQL, so only
    // allow known-safe operators.
    if (!isValidOperator(operator)) {
      // Do not include raw inputs in logs or responses. Provide a generic error message.
      return failed(this).output("Invalid operator provided.").build();
    }

    // Validate and sanitize account and injection values. Reject inputs with disallowed
    // characters or excessive length.
    String safeAccount = sanitizeInput(account);
    String safeInjection = sanitizeInput(injection);

    if (safeAccount == null || safeInjection == null) {
      return failed(this).output("Invalid input provided.").build();
    }

    // Build the accountName the same way as before but now both parts are validated. The
    // resulting string will be bound as a parameter in a PreparedStatement to avoid SQL injection.
    String accountName = safeAccount + " " + operator.trim() + " " + safeInjection;

    return injectableQuery(accountName);
  }

  protected AttackResult injectableQuery(String accountName) {
    String query = "";
    try (Connection connection = dataSource.getConnection()) {
      // Use a parameterized query to ensure user-supplied values are treated as data.
      query = "SELECT * FROM user_data WHERE first_name = 'John' and last_name = ?";
      try (PreparedStatement ps =
          connection.prepareStatement(
              query, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_UPDATABLE)) {
        ps.setString(1, accountName);
        try (ResultSet results = ps.executeQuery()) {

          if ((results != null) && (results.first())) {
            ResultSetMetaData resultsMetaData = results.getMetaData();
            StringBuilder output = new StringBuilder();

            output.append(writeTable(results, resultsMetaData));
            results.last();

            // If they get back more than one user they succeeded
            if (results.getRow() >= 6) {
              return success(this)
                  .feedback("sql-injection.5a.success")
                  .output("Your query was: " + query + EXPLANATION)
                  .feedbackArgs(output.toString())
                  .build();
            } else {
              return failed(this).output(output.toString() + "<br> Your query was: " + query).build();
            }
          } else {
            return failed(this)
                .feedback("sql-injection.5a.no.results")
                .output("Your query was: " + query)
                .build();
          }
        }
      } catch (SQLException sqle) {
        return failed(this).output(sqle.getMessage() + "<br> Your query was: " + query).build();
      }
    } catch (Exception e) {
      return failed(this)
          .output(
              this.getClass().getName() + " : " + e.getMessage() + "<br> Your query was: " + query)
          .build();
    }
  }

  private boolean isValidOperator(String operator) {
    if (operator == null) {
      return false;
    }
    String trimmed = operator.trim();
    String normalized = trimmed.toUpperCase();
    // Keep '=' as-is for comparison
    if ("=".equals(trimmed)) {
      normalized = "=";
    }
    return ALLOWED_OPERATORS.contains(normalized);
  }

  private String sanitizeInput(String input) {
    if (input == null) {
      return null;
    }
    String trimmed = input.trim();
    if (trimmed.length() == 0 || trimmed.length() > MAX_INPUT_LENGTH) {
      return null;
    }
    if (!VALID_INPUT_PATTERN.matcher(trimmed).matches()) {
      return null;
    }
    return trimmed;
  }

  public static String writeTable(ResultSet results, ResultSetMetaData resultsMetaData)
      throws SQLException {
    int numColumns = resultsMetaData.getColumnCount();
    results.beforeFirst();
    StringBuilder t = new StringBuilder();
    t.append("<p>");

    if (results.next()) {
      for (int i = 1; i < (numColumns + 1); i++) {
        t.append(resultsMetaData.getColumnName(i));
        t.append(", ");
      }

      t.append("<br />");
      results.beforeFirst();

      while (results.next()) {

        for (int i = 1; i < (numColumns + 1); i++) {
          t.append(results.getString(i));
          t.append(", ");
        }

        t.append("<br />");
      }

    } else {
      t.append("Query Successful; however no data was returned from this query.");
    }

    t.append("</p>");
    return (t.toString());
  }
}
